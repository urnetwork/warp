package main

// The Docker Engine API on the daemon's unix socket, for the one listing the
// run loop makes on every pass: its block's running containers. `docker ps`
// started a docker client (and, before that, sudo) every 5 s in every warp
// unit, about six process pairs a second on an edge; an API request starts
// none. Deploys, retirements and everything else keep the docker client.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The socket the docker client talks to when DOCKER_HOST is unset.
const defaultDockerEngineSocket = "/var/run/docker.sock"

// How the run loop polls between deploys.
type runPollSettings struct {
	// How long the loop waits between passes. Between deploys a pass reads the
	// block's selected version and, while that version runs, lists the block's
	// running containers once, so this also bounds how long a container that
	// exited goes unnoticed before the loop deploys it again: one wait, plus
	// the next pass's version read and listing. 5 s (WarpPollTimeout).
	// Non-positive starts the next pass at once.
	pollTimeout time.Duration
	// How long one Docker Engine API listing may take. Past it, or on any
	// other failure of the API, the pass lists with the docker client instead,
	// as before the API; that listing has no deadline. Non-positive leaves the
	// API listing no deadline of its own either.
	dockerEngineTimeout time.Duration
}

func defaultRunPollSettings() *runPollSettings {
	return &runPollSettings{
		pollTimeout:         WarpPollTimeout,
		dockerEngineTimeout: 30 * time.Second,
	}
}

// An API version as the daemon reports it, such as 1.47.
var dockerEngineApiVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// A client of the Docker Engine API on a unix socket. It speaks the daemon's
// own API version, read from /_ping as the docker client does, and reads it
// again after a failed request, so a daemon upgrade is followed. Safe to use
// from several goroutines.
type dockerEngine struct {
	socketPath string
	client     *http.Client

	stateLock sync.Mutex
	// "" until read
	apiVersion string
}

// The engine at socketPath.
func newDockerEngineAt(socketPath string) *dockerEngine {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		// the run loop's one listing per pass reuses one connection
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
	}
	return &dockerEngine{
		socketPath: socketPath,
		client:     &http.Client{Transport: transport},
	}
}

// The engine the docker client of this process would use: the unix socket in
// DOCKER_HOST, or the default socket when DOCKER_HOST is unset. nil, with the
// reason, when DOCKER_HOST names another transport: the run loop then lists
// with the docker client.
func newDockerEngine() (*dockerEngine, error) {
	return dockerEngineForHost(os.Getenv("DOCKER_HOST"))
}

func dockerEngineForHost(dockerHost string) (*dockerEngine, error) {
	if dockerHost == "" {
		return newDockerEngineAt(defaultDockerEngineSocket), nil
	}
	if socketPath, ok := strings.CutPrefix(dockerHost, "unix://"); ok && socketPath != "" {
		return newDockerEngineAt(socketPath), nil
	}
	return nil, fmt.Errorf("DOCKER_HOST %q is not a unix socket", dockerHost)
}

// One container of a /containers/json listing; only the id is read.
type dockerEngineContainer struct {
	Id string `json:"Id"`
}

// The running containers whose names match the docker name filter pattern
// (containerNamePrefixPattern), as `docker ps -f name=<pattern> --format
// {{.ID}}` lists them: the same request the docker client sends (running
// containers only), in the daemon's order, with ids shortened as the client
// prints them.
func (self *dockerEngine) runningContainerIds(ctx context.Context, namePattern string) ([]string, error) {
	containers, err := self.listContainers(ctx, namePattern)
	if err != nil {
		// read the version again next time
		self.stateLock.Lock()
		self.apiVersion = ""
		self.stateLock.Unlock()
		return nil, fmt.Errorf("docker engine %s: %w", self.socketPath, err)
	}
	containerIds := []string{}
	for _, container := range containers {
		if container.Id == "" {
			return nil, errors.New("docker engine listing omitted a container id")
		}
		containerIds = append(containerIds, shortContainerId(container.Id))
	}
	return containerIds, nil
}

func (self *dockerEngine) listContainers(ctx context.Context, namePattern string) ([]dockerEngineContainer, error) {
	apiVersion, err := self.getApiVersion(ctx)
	if err != nil {
		return nil, err
	}
	filters, err := json.Marshal(map[string]map[string]bool{
		"name": {namePattern: true},
	})
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	query.Set("filters", string(filters))
	response, err := self.get(ctx, "/v"+apiVersion+"/containers/json?"+query.Encode())
	if err != nil {
		return nil, err
	}
	defer closeDockerEngineResponse(response)
	var containers []dockerEngineContainer
	if err := json.NewDecoder(response.Body).Decode(&containers); err != nil {
		return nil, err
	}
	return containers, nil
}

// The daemon's API version, from /_ping the first time.
func (self *dockerEngine) getApiVersion(ctx context.Context) (string, error) {
	self.stateLock.Lock()
	apiVersion := self.apiVersion
	self.stateLock.Unlock()
	if apiVersion != "" {
		return apiVersion, nil
	}
	response, err := self.get(ctx, "/_ping")
	if err != nil {
		return "", err
	}
	closeDockerEngineResponse(response)
	apiVersion = response.Header.Get("Api-Version")
	if !dockerEngineApiVersionPattern.MatchString(apiVersion) {
		return "", fmt.Errorf("ping reported API version %q", apiVersion)
	}
	self.stateLock.Lock()
	self.apiVersion = apiVersion
	self.stateLock.Unlock()
	return apiVersion, nil
}

// A GET of path that the daemon answered with 200. Another status is an
// error with the daemon's message.
func (self *dockerEngine) get(ctx context.Context, path string) (*http.Response, error) {
	// the host is not used on a unix socket
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, maxCommandStderrLogBytes))
		response.Body.Close()
		return nil, fmt.Errorf("%s: %s: %s", path, response.Status, boundedCommandStderr(body))
	}
	return response, nil
}

// Reads what is left of a response, up to a bound, so its connection is
// reused, and closes it.
func closeDockerEngineResponse(response *http.Response) {
	io.Copy(io.Discard, io.LimitReader(response.Body, maxCommandStderrLogBytes))
	response.Body.Close()
}

// A container id as `docker ps` prints it: without an algorithm prefix, and
// its first 12 characters.
func shortContainerId(containerId string) string {
	if _, id, ok := strings.Cut(containerId, ":"); ok {
		containerId = id
	}
	if 12 < len(containerId) {
		return containerId[:12]
	}
	return containerId
}
