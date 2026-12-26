package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"os"
	// "os/exec"
	"encoding/json"
	"path/filepath"
	"time"
	// "strings"
	// "math"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"sort"
	// "context"
	"bytes"
	"strings"
	"sync"

	"golang.org/x/exp/maps"
	// "golang.org/x/sync/semaphore"

	"github.com/coreos/go-semver/semver"

	"github.com/urnetwork/warp"
	"github.com/urnetwork/warp/services"
)

// see https://docs.docker.com/docker-hub/api/deprecated/

func newLocalVersion() string {
	host, err := os.Hostname()
	if err != nil {
		host = "nohost"
	}
	now := time.Now()
	year, month, day := now.Date()
	return fmt.Sprintf("%d.%d.%d-%s", year, month, day, host)
}

func newVersionCode() int {
	// seconds since company founding
	companyFoundedTime, err := time.Parse(time.DateOnly, "2023-05-23")
	if err != nil {
		panic(err)
	}
	secondsSince := time.Now().Sub(companyFoundedTime) / time.Second
	// leave a 0 at the end of the base version code so that we can add in various flavors if needed
	return int(secondsSince * 10)
}

type WarpState struct {
	warpHome        string
	warpVersionHome string
	warpSettings    *WarpSettings
	versionSettings *VersionSettings
}

func (self *WarpState) getVersion(build bool, docker bool) string {
	stagedVersion := self.versionSettings.StagedVersion

	var version string
	if stagedVersion == nil || *stagedVersion == "local" {
		version = newLocalVersion()
	} else {
		version = *stagedVersion
	}

	if build {
		stagedVersionCode := self.versionSettings.StagedVersionCode
		if stagedVersion == nil || *stagedVersion == "local" {
			version = fmt.Sprintf("%s+%d", version, newVersionCode())
		} else {
			version = fmt.Sprintf("%s+%d", version, *stagedVersionCode)
		}
	}

	if docker {
		version = convertVersionToDocker(version)
	}

	return version
}

func (self *WarpState) getVersionCode() int {
	stagedVersionCode := self.versionSettings.StagedVersionCode
	if stagedVersionCode != nil {
		return *stagedVersionCode
	} else {
		return newVersionCode()
	}
}

type WarpSettings struct {
	DockerNamespace   *string `json:"dockerNamespace,omitempty"`
	DockerHubUsername *string `json:"dockerHubUsername,omitempty"`
	DockerHubToken    *string `json:"dockerHubToken,omitempty"`
	VaultHome         *string `json:"vaultHome,omitempty"`
	ScopedVaultHome   *string `json:"scopedVaultHome,omitempty"`
	ConfigHome        *string `json:"configHome,omitempty"`
	SiteHome          *string `json:"siteHome,omitempty"`
	// the host directory a block's `mount: {run: yes}` binds, beside the vault, config,
	// site and data mounts (sidecar DESIGN §19.5's W12): the dns signer's socket.
	RunHome *string `json:"runHome,omitempty"`
	// the signer-only secret home, outside the vault tree, where the dns signers'
	// scoped secret files resolve and no other service's do (sidecar DESIGN §12.6's
	// keys, owner decision 809): the current ZSK, which no whole-vault mount reaches.
	SignerVaultHome *string `json:"signerVaultHome,omitempty"`
}

func (self *WarpSettings) RequireDockerNamespace() string {
	if self.DockerNamespace == nil {
		panic("WARP_DOCKER_NAMESPACE is not set. Use warpctl init.")
	}
	return *self.DockerNamespace
}

func (self *WarpSettings) RequireDockerHubUsername() string {
	if self.DockerHubUsername == nil {
		panic("WARP_DOCKER_HUB_USERNAME is not set. Use warpctl init.")
	}
	return *self.DockerHubUsername
}

func (self *WarpSettings) RequireDockerHubToken() string {
	if self.DockerHubToken == nil {
		panic("WARP_DOCKER_HUB_TOKEN is not set. Use warpctl init.")
	}
	return *self.DockerHubToken
}

func (self *WarpSettings) RequireWarpHome() string {
	warpHome := os.Getenv("WARP_HOME")
	if warpHome != "" {
		return warpHome
	}
	panic("WARP_HOME is not set. Use warpctl init.")
}

func (self *WarpSettings) RequireVaultHome() string {
	if self.VaultHome != nil {
		return *self.VaultHome
	}
	warpVaultHome := os.Getenv("WARP_VAULT_HOME")
	if warpVaultHome != "" {
		return warpVaultHome
	}
	return filepath.Join(self.RequireWarpHome(), "vault")
}

// RequireScopedVaultHome is where a host keeps the vault files only some
// services may read, such as the keys of their address hashes. No unit mounts
// the directory whole: a service gets each file its secret_files lists, read
// only at /srv/warp/secrets/<file> (scopedSecretMountArgs), and a file absent
// here is taken from the vault home as before. The edges install it beside
// the vault, at $WARP_HOME/vault-scoped (xops playbook-edges.yml).
func (self *WarpSettings) RequireScopedVaultHome() string {
	if self.ScopedVaultHome != nil {
		return *self.ScopedVaultHome
	}
	warpScopedVaultHome := os.Getenv("WARP_SCOPED_VAULT_HOME")
	if warpScopedVaultHome != "" {
		return warpScopedVaultHome
	}
	return filepath.Join(self.RequireWarpHome(), "vault-scoped")
}

func (self *WarpSettings) RequireConfigHome() string {
	if self.ConfigHome != nil {
		return *self.ConfigHome
	}
	warpConfigHome := os.Getenv("WARP_CONFIG_HOME")
	if warpConfigHome != "" {
		return warpConfigHome
	}
	return filepath.Join(self.RequireWarpHome(), "config")
}

func (self *WarpSettings) RequireSiteHome() string {
	if self.SiteHome != nil {
		return *self.SiteHome
	}
	warpSiteHome := os.Getenv("WARP_SITE_HOME")
	if warpSiteHome != "" {
		return warpSiteHome
	}
	return filepath.Join(self.RequireWarpHome(), "site")
}

// The run mount's host directory: runHome, else WARP_RUN_HOME, else WARP_HOME/run.
func (self *WarpSettings) RequireRunHome() string {
	if self.RunHome != nil {
		return *self.RunHome
	}
	warpRunHome := os.Getenv("WARP_RUN_HOME")
	if warpRunHome != "" {
		return warpRunHome
	}
	return filepath.Join(self.RequireWarpHome(), "run")
}

// The signer-only secret home: signerVaultHome, else WARP_SIGNER_VAULT_HOME, else
// WARP_HOME/vault-signer, a sibling of the vault, so a whole-vault mount never holds it.
func (self *WarpSettings) RequireSignerVaultHome() string {
	if self.SignerVaultHome != nil {
		return *self.SignerVaultHome
	}
	warpSignerVaultHome := os.Getenv("WARP_SIGNER_VAULT_HOME")
	if warpSignerVaultHome != "" {
		return warpSignerVaultHome
	}
	return filepath.Join(self.RequireWarpHome(), "vault-signer")
}

type VersionSettings struct {
	StagedVersion     *string `json:"stagedVersion,omitempty"`
	StagedVersionCode *int    `json:"stagedVersionCode,omitempty"`
}

func getWarpState() *WarpState {
	warpHome := os.Getenv("WARP_HOME")
	if warpHome == "" {
		panic("WARP_HOME must be set.")
	}
	warpVersionHome := os.Getenv("WARP_VERSION_HOME")
	if warpVersionHome == "" {
		warpVersionHome = warpHome
	}

	var err error

	var warpSettings WarpSettings
	warpJson, err := os.ReadFile(filepath.Join(warpHome, "warp.json"))
	if err == nil {
		err = json.Unmarshal(warpJson, &warpSettings)
		if err != nil {
			panic(err)
		}
	}

	var versionSettings VersionSettings
	versionJson, err := os.ReadFile(filepath.Join(warpVersionHome, "version.json"))
	if err == nil {
		err = json.Unmarshal(versionJson, &versionSettings)
		if err != nil {
			panic(err)
		}
	}

	return &WarpState{
		warpHome:        warpHome,
		warpVersionHome: warpVersionHome,
		warpSettings:    &warpSettings,
		versionSettings: &versionSettings,
	}
}

func setWarpState(state *WarpState) {
	warpHome := os.Getenv("WARP_HOME")
	if warpHome == "" {
		panic("WARP_HOME must be set.")
	}
	warpVersionHome := os.Getenv("WARP_VERSION_HOME")
	if warpVersionHome == "" {
		warpVersionHome = warpHome
	}

	var err error

	warpJson, err := json.Marshal(state.warpSettings)
	if err != nil {
		panic(err)
	}
	err = os.WriteFile(filepath.Join(warpHome, "warp.json"), warpJson, os.FileMode(0770))
	if err != nil {
		panic(err)
	}

	versionJson, err := json.Marshal(state.versionSettings)
	if err != nil {
		panic(err)
	}
	err = os.WriteFile(filepath.Join(warpVersionHome, "version.json"), versionJson, os.FileMode(0770))
	if err != nil {
		panic(err)
	}
}

type DockerHubLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type DockerHubLoginResponse struct {
	Token string `json:"token"`
}

type DockerHubReposResponse struct {
	NextUrl *string                         `json:"next"`
	Results []*DockerHubReposResponseResult `json:"results"`
}

type DockerHubReposResponseResult struct {
	Name              string `json:"name"`
	RepositoryType    string `json:"repository_type"`
	StatusDescription string `json:"status_description"`
}

type DockerHubTagsResponse struct {
	NextUrl *string                        `json:"next"`
	Results []*DockerHubTagsResponseResult `json:"results"`
}

type DockerHubTagsResponseResult struct {
	// Tags []DockerHubTagsResponseResultTag `json:"tags"`
	Name        string `json:"name"`
	Status      string `json:"tag_status"`
	ContentType string `json:"content_type"`
	Digest      string `json:"digest"`
}

// type DockerHubImagesResponseResultTag struct {
//     Tag string `json:"tag"`
//     IsCurrent bool `json:"is_current"`
// }

type DockerHubClient struct {
	warpState       *WarpState
	httpClient      *http.Client
	tokenCreateTime time.Time
	token           string
}

func NewDockerHubClient(warpState *WarpState) *DockerHubClient {
	dockerHubClient := &DockerHubClient{
		warpState:  warpState,
		httpClient: warp.DefaultHttpClient(),
	}
	dockerHubClient.Login()

	return dockerHubClient
}

func readDockerHubResponse(response *http.Response, operation string) ([]byte, error) {
	if response.StatusCode < http.StatusOK || http.StatusMultipleChoices <= response.StatusCode {
		_ = response.Body.Close()
		return nil, fmt.Errorf("Docker Hub %s returned HTTP status %d", operation, response.StatusCode)
	}

	body, err := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return body, nil
}

func (self *DockerHubClient) Login() {
	dockerHubLoginRequest := DockerHubLoginRequest{
		Username: self.warpState.warpSettings.RequireDockerHubUsername(),
		Password: self.warpState.warpSettings.RequireDockerHubToken(),
	}
	loginRequestJson, err := json.Marshal(dockerHubLoginRequest)
	if err != nil {
		panic(err)
	}
	loginRequest, err := http.NewRequest(
		"POST",
		"https://hub.docker.com/v2/users/login",
		bytes.NewReader(loginRequestJson),
	)
	if err != nil {
		panic(err)
	}
	loginRequest.Header.Add("Content-Type", "application/json")
	loginResponse, err := self.httpClient.Do(loginRequest)
	if err != nil {
		panic(err)
	}

	var dockerHubLoginResponse DockerHubLoginResponse
	body, err := readDockerHubResponse(loginResponse, "login")
	if err != nil {
		panic(err)
	}
	err = json.Unmarshal(body, &dockerHubLoginResponse)
	if err != nil {
		panic(err)
	}

	self.token = dockerHubLoginResponse.Token
}

func (self *DockerHubClient) AddAuthorizationHeader(request *http.Request) {
	request.Header.Add("Authorization", fmt.Sprintf("Bearer %s", self.token))
}

func (self *DockerHubClient) NamespaceUrl(path string) string {
	return fmt.Sprintf(
		"https://hub.docker.com/v2/namespaces/%s%s",
		self.warpState.warpSettings.RequireDockerNamespace(),
		path,
	)
}

type ServiceMeta struct {
	envs            []string
	services        []string
	blocks          []string
	envVersionMetas map[string]map[string]*VersionMeta
}

func (self *DockerHubClient) getServiceMeta() (*ServiceMeta, error) {
	repoNames := []string{}

	url := self.NamespaceUrl("/repositories")
	for {
		reposRequest, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}
		self.AddAuthorizationHeader(reposRequest)

		reposResponse, err := self.httpClient.Do(reposRequest)
		if err != nil {
			return nil, err
		}

		var dockerHubReposResponse DockerHubReposResponse
		body, err := readDockerHubResponse(reposResponse, "repository list")
		if err != nil {
			return nil, err
		}
		err = json.Unmarshal(body, &dockerHubReposResponse)
		if err != nil {
			return nil, err
		}

		for _, result := range dockerHubReposResponse.Results {
			if result.StatusDescription == "active" {
				repoNames = append(repoNames, result.Name)
			}
		}

		if dockerHubReposResponse.NextUrl == nil {
			break
		}
		url = *dockerHubReposResponse.NextUrl
	}

	Err.Printf("Found repo names %s\n", strings.Join(repoNames, ", "))

	envVersionMetas := map[string]map[string]*VersionMeta{}

	envsMap := map[string]bool{}
	servicesMap := map[string]bool{}
	blocksMap := map[string]bool{}

	// a service repo is named <env>-<service>
	repoRegex := regexp.MustCompile("^([^-]+)-(.+)$")
	for _, repoName := range repoNames {
		groups := repoRegex.FindStringSubmatch(repoName)
		if groups == nil {
			continue
		}

		env := groups[1]
		service := groups[2]

		versionMeta, err := self.getVersionMeta(env, service)
		if err != nil {
			return nil, err
		}

		if envVersionMetas[env] == nil {
			envVersionMetas[env] = map[string]*VersionMeta{}
		}
		envVersionMetas[env][service] = versionMeta

		envsMap[env] = true
		servicesMap[service] = true
		for block, _ := range versionMeta.latestBlocks {
			blocksMap[block] = true
		}
	}

	envs := maps.Keys(envsMap)
	services := maps.Keys(servicesMap)
	blocks := maps.Keys(blocksMap)

	return &ServiceMeta{
		envs:            envs,
		services:        services,
		blocks:          blocks,
		envVersionMetas: envVersionMetas,
	}, nil
}

type VersionMeta struct {
	env          string
	service      string
	versions     []semver.Version
	latestBlocks map[string]semver.Version
}

func (self *DockerHubClient) getVersionMeta(env string, service string) (*VersionMeta, error) {
	versionsMap := map[semver.Version]bool{}
	latestBlocks := map[string]semver.Version{}

	// digest -> versions
	digestImageVersions := map[string][]semver.Version{}
	// block -> digest
	blockLatestDigests := map[string]string{}

	latestRegex := regexp.MustCompile("^(.*)-latest$")

	url := self.NamespaceUrl(fmt.Sprintf("/repositories/%s-%s/tags", env, service))
	for {
		imagesRequest, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}
		self.AddAuthorizationHeader(imagesRequest)

		imagesResponse, err := self.httpClient.Do(imagesRequest)
		if err != nil {
			return nil, err
		}
		var dockerHubTagsResponse DockerHubTagsResponse
		body, err := readDockerHubResponse(imagesResponse, "tag list")
		if err != nil {
			return nil, err
		}
		err = json.Unmarshal(body, &dockerHubTagsResponse)
		if err != nil {
			return nil, err
		}

		for _, result := range dockerHubTagsResponse.Results {
			if result.Status == "active" {
				versionStr := convertVersionFromDocker(result.Name)
				if version, err := semver.NewVersion(versionStr); err == nil {
					imageVersions := append(digestImageVersions[result.Digest], *version)
					digestImageVersions[result.Digest] = imageVersions
					versionsMap[*version] = true
				} else if groups := latestRegex.FindStringSubmatch(result.Name); groups != nil {
					block := groups[1]
					blockLatestDigests[block] = result.Digest
				}
			}
		}

		if dockerHubTagsResponse.NextUrl == nil {
			break
		}
		url = *dockerHubTagsResponse.NextUrl
	}

	// Resolve each observed latest tag against exactly one semantic version tag
	// on the same image. A repository with no latest tags may legitimately be
	// empty, but silently dropping an unresolved latest tag produces a partial
	// deployment map.
	blocks := maps.Keys(blockLatestDigests)
	sort.Strings(blocks)
	for _, block := range blocks {
		latestDigest := blockLatestDigests[block]
		imageVersions := digestImageVersions[latestDigest]
		if len(imageVersions) != 1 {
			return nil, fmt.Errorf(
				"Docker Hub tag list has a latest block resolving to %d semantic version tags",
				len(imageVersions),
			)
		}
		latestBlocks[block] = imageVersions[0]
	}

	return &VersionMeta{
		env:          env,
		service:      service,
		versions:     maps.Keys(versionsMap),
		latestBlocks: latestBlocks,
	}, nil
}

// Replaces pollStatusUntil when set, so a test of a poll whose status urls
// come from the services config reaches no network. Nil polls.
var pollStatusUntilFunc func(env string, service string, sampleCount int, statusUrls []string, targetVersion string, timeout time.Duration) error

func pollStatusUntil(
	env string,
	service string,
	sampleCount int,
	statusUrls []string,
	targetVersion string,
	timeout time.Duration,
	fronts ...string,
) error {
	if pollStatusUntilFunc != nil {
		return pollStatusUntilFunc(env, service, sampleCount, statusUrls, targetVersion, timeout)
	}
	startTime := time.Now()
	for {
		statusVersions := sampleStatusVersions(statusToken(env, statusUrls), sampleCount, statusUrls, fronts...)

		serviceCount := 0
		serviceVersions := []semver.Version{}
		configCount := 0
		configVersions := []semver.Version{}

		for version, count := range statusVersions.versions {
			serviceVersions = append(serviceVersions, version)
			serviceCount += count
		}
		for version, count := range statusVersions.configVersions {
			configVersions = append(configVersions, version)
			configCount += count
		}

		semverSortWithBuild(serviceVersions)
		semverSortWithBuild(configVersions)

		if 0 < len(statusVersions.errors) {
			Out.Printf("** errors **:\n")
			for errorMessage, count := range statusVersions.errors {
				Out.Printf("    %s: %d\n", errorMessage, count)
			}
		}
		if 0 < statusVersions.lbAltFrontCount {
			Out.Printf("lb_alt front samples (no lb version): %d\n", statusVersions.lbAltFrontCount)
		}

		Out.Printf("%s versions:\n", service)
		for _, version := range serviceVersions {
			count := statusVersions.versions[version]
			percent := float32(100.0*count) / float32(serviceCount)
			Out.Printf("    %s: %d (%.1f%%)\n", version.String(), count, percent)
		}

		Out.Printf("config versions:\n")
		for _, version := range configVersions {
			count := statusVersions.configVersions[version]
			percent := float32(100.0*count) / float32(configCount)
			Out.Printf("    %s: %d (%.1f%%)\n", version.String(), count, percent)
		}

		if targetVersion == "" {
			break
		}
		if len(serviceVersions) == 1 &&
			serviceVersions[0].String() == targetVersion &&
			len(statusVersions.errors) == 0 {
			break
		}

		Out.Printf("\n")

		if timeout < 0 {
			time.Sleep(10 * time.Second)
		} else if timeout == 0 {
			return fmt.Errorf("deployment status did not reach %s version %s before the poll timeout", service, targetVersion)
		} else {
			remainingTimeout := timeout - time.Now().Sub(startTime)
			if remainingTimeout <= 0 {
				return fmt.Errorf("deployment status did not reach %s version %s before the poll timeout", service, targetVersion)
			} else {
				time.Sleep(min(remainingTimeout, 10*time.Second))
			}
		}
	}
	return nil
}

func pollStatus(
	env string,
	service string,
	sampleCount int,
	statusUrls []string,
) (
	serviceVersionPercents map[semver.Version]float32,
	configVersionPercents map[semver.Version]float32,
	errorMessageCounts map[string]int,
) {
	serviceVersionPercents = map[semver.Version]float32{}
	configVersionPercents = map[semver.Version]float32{}
	errorMessageCounts = map[string]int{}

	statusVersions := sampleStatusVersions(statusToken(env, statusUrls), sampleCount, statusUrls, statusFrontAddresses(env, service)...)

	serviceCount := 0
	serviceVersions := []semver.Version{}
	configCount := 0
	configVersions := []semver.Version{}

	for version, count := range statusVersions.versions {
		serviceVersions = append(serviceVersions, version)
		serviceCount += count
	}
	for version, count := range statusVersions.configVersions {
		configVersions = append(configVersions, version)
		configCount += count
	}

	if 0 < len(statusVersions.errors) {
		for errorMessage, count := range statusVersions.errors {
			errorMessageCounts[errorMessage] = count
		}
	}

	for _, version := range serviceVersions {
		count := statusVersions.versions[version]
		percent := float32(100.0*count) / float32(serviceCount)
		serviceVersionPercents[version] = percent
	}

	for _, version := range configVersions {
		count := statusVersions.configVersions[version]
		percent := float32(100.0*count) / float32(configCount)
		configVersionPercents[version] = percent
	}

	return
}

type WarpStatusResponse struct {
	Version       string `json:"version"`
	ConfigVersion string `json:"config_version"`
	Status        string `json:"status"`
	// set by a front that answers an lb status route itself in place of an
	// nginx lb; see warpStatusFrontLbAlt
	Front string `json:"front"`
	// the live switches the block goes by (switches_cmd.go); nil from a program
	// that knows none
	Switches *string `json:"switches"`
}

// The front of connect's lb_alt status answer on an lb interface it fronts
// (server/LBALT-IMPL.md §2.6). Its version is connect's, not the lb's, so the
// lb version polls (`deploy lb`, `ls versions`) leave these samples out.
const warpStatusFrontLbAlt = "lbalt"

func (self *WarpStatusResponse) IsError() bool {
	// a status starting with the word "error" is recorded as an error.
	// both separator forms count: the readiness latch "error not ready ..."
	// and the collectStatus formatting "error: ..." (the colon form was
	// previously missed, letting an erroring status pass the deploy poll)
	errorRegex := regexp.MustCompile("^(?i)error(\\s|:)")
	return errorRegex.MatchString(self.Status)
}

type StatusVersions struct {
	versions       map[semver.Version]int
	configVersions map[semver.Version]int
	errors         map[string]int
	// samples connect's lb_alt front answered, which count as no version and
	// no error
	lbAltFrontCount int
}

const statusRequestFailed = "error status request failed"

// A front only serves the services on its own host. When placement excludes
// some DNS load-balancer members, use the configured fronts that do serve the
// service. The URL still supplies the control-plane HTTP host and TLS name.
func statusFrontAddresses(env string, service string) []string {
	if service == "lb" {
		return nil
	}
	return placedStatusFrontAddresses(getServicesConfig(env).Latest(), service)
}

func placedStatusFrontAddresses(version *services.ServicesConfigVersion, service string) []string {
	serviceConfig := version.Services[service]
	if version.Lb == nil || serviceConfig == nil {
		return nil
	}
	frontHosts := map[string]bool{}
	for _, host := range services.HostsForService(version, service) {
		frontHosts[host] = serviceConfig.HostInterface(host) == ""
	}
	var addresses []string
	excluded := false
	for host, interfaces := range version.Lb.Interfaces {
		var hostAddresses []string
		for _, front := range interfaces {
			// Match the DNS LB member set. Its IPv4 address also works for a
			// builder that lacks an IPv6 route to a particular front.
			if !front.Transparent && front.Ipv4 != "" {
				hostAddresses = append(hostAddresses, front.Ipv4)
			}
		}
		if len(hostAddresses) == 0 {
			continue
		}
		if !frontHosts[host] {
			excluded = true
			continue
		}
		sort.Strings(hostAddresses)
		addresses = append(addresses, hostAddresses[0])
	}
	if !excluded {
		return nil
	}
	sort.Strings(addresses)
	return addresses
}

// The request header of the operator status token, without which an lb front
// that lists tokens answers its hidden `/by/` routes as unknown paths (server
// nginx/route_http_operator.go).
const lbStatusTokenHeader = "X-UR-Status-Token"

// The operator status token the env's services config has warpctl send with the
// samples of statusUrls, or "" for none. The token goes over https only
// (sampleStatusVersions), so without an https url there is none to send, and
// the services config, which holds secrets, is not opened.
func statusToken(env string, statusUrls []string) string {
	if !slices.ContainsFunc(statusUrls, statusUrlCarriesToken) {
		return ""
	}
	return getServicesConfig(env).GetLbStatusToken()
}

// Whether a sample of statusUrl may carry the operator status token: over plain
// http anyone on the path would read it.
func statusUrlCarriesToken(statusUrl string) bool {
	return strings.HasPrefix(statusUrl, "https://")
}

// The trust of the status samples' TLS connections. Nil verifies against the
// system roots; a test sets the roots of its own front.
var sampleStatusTlsConfig *tls.Config

// Samples each status url from new connections. Each request carries token,
// when it isn't empty, over https only: on plain http anyone on the path would
// read it. No redirect is followed, since a status route never answers with
// one and the header would go along to wherever it led.
func sampleStatusVersions(token string, sampleCount int, statusUrls []string, fronts ...string) *StatusVersions {
	resultsMutex := sync.Mutex{}
	versions := map[semver.Version]int{}
	configVersions := map[semver.Version]int{}
	errors := map[string]int{}
	lbAltFrontCount := 0

	addResults := func(statusResponse *WarpStatusResponse) {
		resultsMutex.Lock()
		defer resultsMutex.Unlock()

		// An lb status route on an lb_alt interface is answered by connect's
		// front, with connect's version: no sample of the lb's version. Only
		// the lb status route answers this way; block and service routes reach
		// the blocks' own status.
		if statusResponse.Front == warpStatusFrontLbAlt {
			lbAltFrontCount += 1
			return
		}

		// Transport and HTTP failures are represented locally with an error
		// status and no version. Count that primary failure once; trying to parse
		// its intentionally empty version manufactures a second, misleading
		// "bad version" error for the same request. A real status payload that
		// includes both a version and an error still records both below.
		if statusResponse.Version == "" && statusResponse.IsError() {
			errors[statusResponse.Status] += 1
			return
		}

		if version, err := semver.NewVersion(statusResponse.Version); err == nil {
			versions[*version] += 1
		} else {
			errors[fmt.Sprintf("error status bad version \"%s\" (%s)", statusResponse.Version, statusResponse.Status)] += 1
		}

		if statusResponse.ConfigVersion != "" {
			if configVersion, err := semver.NewVersion(statusResponse.ConfigVersion); err == nil {
				configVersions[*configVersion] += 1
			}
			// no config version is not an error
		}

		if statusResponse.IsError() {
			errors[statusResponse.Status] += 1
		}
	}

	sample := func(statusUrl string, front string, count int, complete chan struct{}) {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 5 * time.Second}
		dial := dialer.DialContext
		if front != "" {
			dial = func(ctx context.Context, network string, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(front, port))
			}
		}
		// do not use connection re-use or keep alives
		// each request should be a new connection
		httpClient := &http.Client{
			Transport: &http.Transport{
				DialContext:           dial,
				TLSClientConfig:       sampleStatusTlsConfig.Clone(),
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				DisableKeepAlives:     true,
				MaxIdleConnsPerHost:   -1,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		sampleOne := func() *WarpStatusResponse {
			statusRequest, err := http.NewRequest("GET", statusUrl, nil)
			if err != nil {
				return &WarpStatusResponse{
					Status: "error could not create request",
				}
			}
			if token != "" && statusUrlCarriesToken(statusUrl) {
				statusRequest.Header.Set(lbStatusTokenHeader, token)
			}

			var remoteAddr net.Addr
			trace := &httptrace.ClientTrace{
				GotConn: func(connInfo httptrace.GotConnInfo) {
					remoteAddr = connInfo.Conn.RemoteAddr()
				},
			}

			statusRequest = statusRequest.WithContext(
				httptrace.WithClientTrace(
					statusRequest.Context(),
					trace,
				),
			)

			statusResponse, err := httpClient.Do(statusRequest)
			if err != nil {
				return &WarpStatusResponse{
					Status: statusRequestFailed,
				}
			}
			defer statusResponse.Body.Close()
			if statusResponse.StatusCode != 200 {
				return &WarpStatusResponse{
					Status: fmt.Sprintf("error http status %d -> %v", statusResponse.StatusCode, remoteAddr),
				}
			}

			var warpStatusResponse WarpStatusResponse
			body, err := io.ReadAll(statusResponse.Body)
			if err != nil {
				panic(err)
			}
			err = json.Unmarshal(body, &warpStatusResponse)
			if err != nil {
				return &WarpStatusResponse{
					Status: fmt.Sprintf("error could not parse status"),
				}
			}

			return &warpStatusResponse
		}

		for i := 0; i < count; i += 1 {
			addResults(sampleOne())
		}

		complete <- struct{}{}
	}

	if len(fronts) == 0 {
		fronts = []string{""}
	}
	numJobs := len(statusUrls) * len(fronts)
	complete := make(chan struct{}, numJobs)
	for _, statusUrl := range statusUrls {
		for index, front := range fronts {
			count := sampleCount / len(fronts)
			if index < sampleCount%len(fronts) {
				count++
			}
			if sampleCount > 0 {
				count = max(1, count)
			}
			go sample(statusUrl, front, count, complete)
		}
	}
	for range numJobs {
		<-complete
	}

	return &StatusVersions{
		versions:        versions,
		configVersions:  configVersions,
		errors:          errors,
		lbAltFrontCount: lbAltFrontCount,
	}
}

func pollLbBlockStatusUntil(env string, service string, blocks []string, targetVersion string, timeout time.Duration) {
	// TODO for lb, if the service config mapped each interface to a public ip,
	// TODO then we could reach individual blocks via a http+ip+host header
	if !getServicesConfig(env).IsStandardStatus(service) {
		return
	}

	if service == "lb" {
		return
	}

	if !getServicesConfig(env).IsLbExposed(service) {
		// the service is not externally exposed
		return
	}

	domain := getServicesConfig(env).GetDomain()
	hiddenPrefix := getServicesConfig(env).GetLbHiddenPrefix()

	blockStatusUrls := []string{}
	for _, block := range blocks {
		var blockStatusUrl string
		if hiddenPrefix == "" {
			blockStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/by/b/%s/%s/status",
				env,
				domain,
				service,
				block,
			)
		} else {
			blockStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/%s/by/b/%s/%s/status",
				env,
				domain,
				hiddenPrefix,
				service,
				block,
			)
		}
		blockStatusUrls = append(blockStatusUrls, blockStatusUrl)
	}

	if err := pollStatusUntil(env, service, 20, blockStatusUrls, targetVersion, timeout, statusFrontAddresses(env, service)...); err != nil {
		panic(err)
	}
}

func pollLbServiceStatusUntil(env string, service string, targetVersion string, timeout time.Duration) {
	if !getServicesConfig(env).IsStandardStatus(service) {
		return
	}

	if service == "lb" {
		// connect's front answers the lb status route of an lb_alt interface
		// with its own version, which the poll leaves out (server/LBALT-IMPL.md
		// §2.6, §7), so with no interface left on nginx there is no lb version
		// to poll, and a deploy's poll would only run to its timeout
		if len(services.NginxLbInterfaces(getServicesConfig(env).Latest())) == 0 {
			Out.Printf("Will not poll the lb version: no lb interface of %s is left on nginx, and connect's lb_alt front answers the lb status route with its own version.\n", env)
			return
		}

		domain := getServicesConfig(env).GetDomain()
		hiddenPrefix := getServicesConfig(env).GetLbHiddenPrefix()

		var serviceStatusUrl string
		if hiddenPrefix == "" {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/status",
				env,
				domain,
			)
		} else {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/%s/status",
				env,
				domain,
				hiddenPrefix,
			)
		}

		if err := pollStatusUntil(env, service, 20, []string{serviceStatusUrl}, targetVersion, timeout); err != nil {
			panic(err)
		}
	} else {
		if !getServicesConfig(env).IsLbExposed(service) {
			// the service is not externally exposed
			return
		}

		domain := getServicesConfig(env).GetDomain()
		hiddenPrefix := getServicesConfig(env).GetLbHiddenPrefix()

		var serviceStatusUrl string
		if hiddenPrefix == "" {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/by/service/%s/status",
				env,
				domain,
				service,
			)
		} else {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/%s/by/service/%s/status",
				env,
				domain,
				hiddenPrefix,
				service,
			)
		}

		if err := pollStatusUntil(env, service, 20, []string{serviceStatusUrl}, targetVersion, timeout, statusFrontAddresses(env, service)...); err != nil {
			panic(err)
		}
	}
}

func convertVersionToDocker(version string) string {
	// replace last + with -
	parts := strings.Split(version, "+")
	if 2 < len(parts) {
		panic("Bad semver: expecting at most one +")
	}
	return strings.Join(parts, "-")
}

func convertVersionFromDocker(dockerVersion string) string {
	// if two tailing -, replace last with +
	parts := strings.Split(dockerVersion, "-")
	if 2 <= len(parts) {
		return fmt.Sprintf("%s+%s", strings.Join(parts[:len(parts)-1], "-"), parts[len(parts)-1])
	} else {
		return strings.Join(parts, "-")
	}
}

func validateBlockStatusSampling(env string, service string) error {
	_, transparent := getBlocksSummary(env, service)
	if transparent {
		return fmt.Errorf("service %q is transparent and has no load-balancer status route", service)
	}
	if !getServicesConfig(env).IsStandardStatus(service) {
		return fmt.Errorf("service %q does not expose standard status", service)
	}
	if service == "lb" {
		return fmt.Errorf("load-balancer block status sampling is not supported")
	}
	if !getServicesConfig(env).IsLbExposed(service) {
		return fmt.Errorf("service %q is not exposed through the load balancer", service)
	}
	return nil
}

type blockStatusPoller func(string, string, []string, string, time.Duration)

type currentVersionStatusPoller func(
	string,
	string,
	int,
	[]string,
) (map[semver.Version]float32, map[semver.Version]float32, map[string]int)

const currentVersionSampleMaxAttempts = 3
const currentVersionSampleRetryDelay = 10 * time.Second

func sampleListedBlockVersions(
	env string,
	service string,
	blocks []string,
	includeBlock func(string) bool,
	poll blockStatusPoller,
) error {
	if err := validateBlockStatusSampling(env, service); err != nil {
		return err
	}
	for _, block := range blocks {
		if includeBlock(block) {
			Out.Printf("[%s][%s]\n", service, block)
			poll(env, service, []string{block}, "", 0)
		}
	}
	return nil
}

// block -> version -> percent
func sampleBlockCurrentVersions(env string, service string, blocks ...string) (map[string]map[semver.Version]float32, error) {
	return sampleBlockCurrentVersionsWith(
		env,
		service,
		pollStatus,
		time.Sleep,
		blocks...,
	)
}

func sampleBlockCurrentVersionsWith(
	env string,
	service string,
	poll currentVersionStatusPoller,
	wait func(time.Duration),
	blocks ...string,
) (map[string]map[semver.Version]float32, error) {
	blockVersionPercents := map[string]map[semver.Version]float32{}

	if err := validateBlockStatusSampling(env, service); err != nil {
		return nil, err
	}

	domain := getServicesConfig(env).GetDomain()
	hiddenPrefix := getServicesConfig(env).GetLbHiddenPrefix()

	for _, block := range blocks {
		var serviceStatusUrl string
		if hiddenPrefix == "" {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/by/b/%s/%s/status",
				env,
				domain,
				service,
				block,
			)
		} else {
			serviceStatusUrl = fmt.Sprintf(
				"https://%s-lb.%s/%s/by/b/%s/%s/status",
				env,
				domain,
				hiddenPrefix,
				service,
				block,
			)
		}

		for attempt := 1; attempt <= currentVersionSampleMaxAttempts; attempt += 1 {
			serviceVersionPercents, _, errorMessageCounts := poll(
				env,
				service,
				20,
				[]string{serviceStatusUrl},
			)
			errorCount := 0
			onlyTransportErrors := len(errorMessageCounts) != 0
			for message, count := range errorMessageCounts {
				errorCount += count
				if count > 0 && message != statusRequestFailed {
					onlyTransportErrors = false
				}
			}
			if errorCount == 0 {
				if len(serviceVersionPercents) == 0 {
					return nil, fmt.Errorf("status sampling for block %q returned no running version", block)
				}
				// Never use the partial versions from an erroring attempt. Only a
				// fully clean sample is evidence for --only-older filtering.
				blockVersionPercents[block] = serviceVersionPercents
				break
			}

			sampleErr := fmt.Errorf("status sampling for block %q returned %d errors", block, errorCount)
			if !onlyTransportErrors || attempt == currentVersionSampleMaxAttempts {
				if attempt == 1 {
					return nil, sampleErr
				}
				return nil, fmt.Errorf("%w after %d attempts", sampleErr, attempt)
			}

			Err.Printf(
				"%v; retrying clean verification in %s (attempt %d/%d)\n",
				sampleErr,
				currentVersionSampleRetryDelay,
				attempt+1,
				currentVersionSampleMaxAttempts,
			)
			wait(currentVersionSampleRetryDelay)
		}
	}

	return blockVersionPercents, nil
}

func filterOlderDeployBlocks(
	deployVersion string,
	deployBlocks []string,
	blockCurrentVersions map[string]map[semver.Version]float32,
) ([]string, error) {
	filteredDeployBlocks := []string{}
	for _, deployBlock := range deployBlocks {
		currentVersions, ok := blockCurrentVersions[deployBlock]
		if !ok || len(currentVersions) == 0 {
			return nil, fmt.Errorf("block %q has no observed running version", deployBlock)
		}

		// The deploy version must be greater than every observed version.
		allOlder := true
		for currentVersion := range currentVersions {
			if semverCmpWithBuild(*semver.New(deployVersion), currentVersion) <= 0 {
				allOlder = false
				Err.Printf("[%s] Current version newer than deploy target %s <> %s. Will ignore this block.\n", deployBlock, currentVersion, deployVersion)
			}
		}
		if allOlder {
			filteredDeployBlocks = append(filteredDeployBlocks, deployBlock)
		}
	}
	return filteredDeployBlocks, nil
}

// test shortest prefix equal
func containerIdsEqual(a string, b string) bool {
	n := min(len(a), len(b))
	if n == 0 {
		return false
	}
	return a[0:n] == b[0:n]
}
