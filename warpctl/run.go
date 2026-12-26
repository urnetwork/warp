package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	// "os/signal"

	"github.com/urnetwork/warp"
	"github.com/urnetwork/warp/services"
	"github.com/urnetwork/warp/switches"
	"golang.org/x/exp/maps"

	"github.com/coreos/go-semver/semver"
	"gopkg.in/yaml.v3"
)

// run supports two network configurations:
// 1. hostNetworking=false
//    This is the old default, where each container has a unique ipv4, and
//    docker runs a `docker-proxy` process that listens on 0.0.0.0/::
//    and translates "external" ports (on the host) to "internal" ports (on the container).
//    A typical packet flow involves user -> lb -> connect -> connect exchange -> lb -> provider,
//    and each arrow is an instance of `docker-proxy` doing packet translation (5 for a typical flow).
// 2. hostNetworking=true
//    This is the new default. In this mode, all containers share the same IP (the docker network IP for the container),
//    and sockets inside the docker container bind directly to the host network.
//    Because the sockets bind to a specific IP instead of 0.0.0.0/::,
//    DNAT is used to translate packets to the destination port to the specific IP:destination port.
//    This configuration uses the kernel/iptables and hence does not involve user space copying of the packets,
//    which results in lower overall latency.

const WarpPollTimeout = 5 * time.Second
const RoutingTableReconcileTimeout = 30 * time.Second
const DuplicateRedirectReconcileInterval = 30 * time.Second
const KillTimeout = 15 * time.Second
const DrainTimeout = 60 * time.Minute
const NewContainerPollTimeout = 120 * time.Second
const configUpdaterStagingSuffix = ".tmp"

const connectListenersReadyHeader = "X-UR-Connect-Listeners-Ready"
const connectUdpListenersHeader = "X-UR-Connect-UDP-Listeners"

var imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const (
	MOUNT_MODE_NO   = "no"
	MOUNT_MODE_YES  = "yes"
	MOUNT_MODE_ROOT = "root"
)

const (
	STATUS_MODE_NO       = "no"
	STATUS_MODE_STANDARD = "standard"
)

type RunWorker struct {
	warpState    *WarpState
	dynamoClient deploymentVersionClient

	env                 string
	service             string
	block               string
	portBlocks          *PortBlocks
	forwardPorts        map[string]map[int]int
	privateServicePorts map[int]bool
	// public udp ports this block publishes itself on the routed interface
	externalUdpPorts map[int]bool
	// public udp ports another block on this host owns, which the lb must leave free
	reservedUdpPorts map[int]bool
	// public tcp ports this block publishes itself on the routed interface
	externalTcpPorts map[int]bool
	// public tcp ports another block on this host owns, which the lb must leave free
	reservedTcpPorts      map[int]bool
	servicesDockerNetwork *DockerNetwork
	routingTable          *RoutingTable
	dockerNetwork         *DockerNetwork
	transparent           bool
	fwMark                int
	domain                string
	runArgs               []string
	memoryLimit           ByteCount
	coreLimit             int
	limitExcludeSubnets   string

	vaultMountMode  string
	configMountMode string
	siteMountMode   string
	dockerMountMode string
	dataMountMode   string
	// W12's run directory (sidecar DESIGN §19.5), the dns signer's socket: the
	// signers and connect alone (services.MayMountRun)
	runMountMode  string
	capNetAdmin   bool
	containerUser string
	secretFiles   []string

	statusMode   string
	statusPrefix string

	hostNetworking bool

	// Serialize candidate warmup and promotion across the host's service groups.
	// Old containers keep their full drain grace after promotion. Default on;
	// disabled with WARPCTL_STAGGER_HOST_DRAIN=0
	staggerHostDrain bool

	envVars map[string]string

	deployedVersion       *semver.Version
	deployedConfigVersion *semver.Version
	// the config version whose `restart: false` holds this block on
	// deployedConfigVersion (see holdConfigVersion); logged once per version
	heldConfigVersion              *semver.Version
	nextRoutingTableReconcile      time.Time
	nextDuplicateRedirectReconcile time.Time
	// the poll line last logged (run_poll_log.go)
	polledVersionsLog polledVersionsLog
	// after a pull that found the disk full (run_pull_space.go)
	pullSpaceWait pullSpaceWait

	// the defaults when nil (getRunPollSettings)
	pollSettings *runPollSettings
	// Where the loop lists its block's running containers on each pass
	// (docker_engine.go). `service run` always sets it. A worker without one
	// lists with the docker client, as the worker tests that fake docker on
	// PATH do.
	dockerEngine *dockerEngine
	// whether the last engine listing failed and the loop listed with the
	// docker client instead; logged on each change
	dockerEngineFailed bool

	// keeps the env's live switches on this host (run_switches.go). nil: none.
	switchesHost *switches.Host

	quitEvent *warp.Event

	retirements             containerRetirements
	pendingDeployment       *deploymentRetirement
	pendingCandidateCleanup string
	orphanDrain             chan error

	// the slot each new process takes (run_deploy_slot.go). nil: the defaults.
	deploySlotSettings *DeploySlotSettings

	// networkInterfaces is injected only by deterministic routing tests. The
	// production default reads the live host interface through net.Interface.
	networkInterfaces func(string) ([]*NetworkInterface, []*NetworkInterface, error)

	// lb_alt (lbalt_worker.go). On an lb unit, lb_alt is in effect on the
	// interface: the unit is routing-only and splits the interface's flows
	// across lbAltBlocks, the lb_alt service's blocks in
	// services.ServiceBlockWeights order, hashing the new tcp flows of
	// lbAltPortHashSources by source address and port, and every other flow
	// by source address alone, and splitting tcp 53 beside udp 53 when
	// lbAltDnsTcp (--lbaltdnstcp; W9). On a block of the lb_alt service on an
	// lb_alt host, lbAltInterfaces are every lb interface of the host, which
	// each generation binds, and lbAltHost is the host's key in services.yml.
	lbAlt                bool
	lbAltHost            string
	lbAltInterfaces      []*lbAltWorkerInterface
	lbAltBlocks          []services.BlockWeight
	lbAltPortHashSources []netip.Prefix
	lbAltDnsTcp          bool
	lbAltSettings        *lbAltWorkerSettings
	lbAltOps             *lbAltWorkerOps
	lbAltState           lbAltWorkerState
}

// Resolve the platform image pulled onto this host into the immutable content
// identity Docker will execute. Running the id, rather than the mutable tag,
// closes the pull-to-run race and gives the process trustworthy provenance.
func inspectPulledImageDigest(imageName string) (string, error) {
	out, err := outAndLog(docker("image", "inspect", "--format={{.Id}}", imageName))
	if err != nil {
		return "", fmt.Errorf("inspect pulled image %s: %w", imageName, err)
	}
	imageDigest := strings.TrimSpace(string(out))
	if !imageDigestPattern.MatchString(imageDigest) {
		return "", fmt.Errorf("pulled image %s has invalid content digest", imageName)
	}
	return imageDigest, nil
}

// Converts the narrow deployment contract into Docker arguments and rejects
// privilege requests outside their explicitly supported service boundary.
func containerIsolationArgs(service string, capNetAdmin bool, containerUser string, dockerMountMode string) ([]string, error) {
	if dockerMountMode == MOUNT_MODE_YES {
		return nil, errors.New("Docker API socket mounts are forbidden")
	}
	// the loader's allowlist again, for a unit written by hand or left from an
	// older config: proxy and the outbound mail edge alone
	if capNetAdmin && !services.MayRequestCapNetAdmin(service) {
		return nil, fmt.Errorf("service %q cannot request CAP_NET_ADMIN", service)
	}
	args := []string{}
	if capNetAdmin {
		args = append(args, "--cap-add=CAP_NET_ADMIN")
	}
	if containerUser != "" {
		args = append(args, "--user", containerUser)
	}
	return args, nil
}

// Resolves regular vault files into read-only mounts while independently
// rejecting traversal and duplicate inputs from stale hand-written units. Each
// file comes from the scoped vault home when it is there, else from the vault
// home (resolveScopedSecretFile). An optional file is skipped only if absent.
func scopedSecretMountArgs(scopedVaultHome string, vaultHome string, env string, secretFiles []string, optionalSecretFiles ...string) ([]string, error) {
	args := []string{}
	seenSecretFiles := map[string]bool{}
	for _, secretFile := range secretFiles {
		if secretFile == "" || filepath.Base(secretFile) != secretFile || !filepath.IsLocal(secretFile) {
			return nil, fmt.Errorf("unsafe scoped secret file %q", secretFile)
		}
		if seenSecretFiles[secretFile] {
			return nil, fmt.Errorf("repeated scoped secret file %q", secretFile)
		}
		seenSecretFiles[secretFile] = true

		secretPath, err := resolveScopedSecretFile(scopedVaultHome, vaultHome, env, secretFile)
		if errors.Is(err, os.ErrNotExist) && slices.Contains(optionalSecretFiles, secretFile) {
			continue
		}
		if err != nil {
			return nil, err
		}
		args = append(args,
			"--mount",
			fmt.Sprintf("type=bind,source=%s,target=/srv/warp/secrets/%s,readonly", secretPath, secretFile),
		)
	}
	return args, nil
}

// The first of <scoped>/<env>/<file>, <scoped>/<file>, <vault>/<env>/<file>
// and <vault>/<file> that exists. The scoped vault home holds the files that
// must stay out of the vault every vault-mounting service sees whole
// (WarpSettings.RequireScopedVaultHome); an empty one is skipped. What is
// found must be a regular file: a symlink, or anything else, is refused rather
// than passed over, so a later candidate can never stand in for it.
func resolveScopedSecretFile(scopedVaultHome string, vaultHome string, env string, secretFile string) (string, error) {
	candidates := []string{}
	for _, home := range []string{scopedVaultHome, vaultHome} {
		if home != "" {
			candidates = append(candidates, filepath.Join(home, env, secretFile), filepath.Join(home, secretFile))
		}
	}
	var err error = os.ErrNotExist
	for _, secretPath := range candidates {
		var secretInfo os.FileInfo
		secretInfo, err = os.Lstat(secretPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("stat scoped secret %q: %w", secretFile, err)
		}
		if !secretInfo.Mode().IsRegular() {
			return "", fmt.Errorf("scoped secret %q is not a regular file", secretFile)
		}
		return secretPath, nil
	}
	return "", fmt.Errorf("stat scoped secret %q: %w", secretFile, err)
}

// The scoped secret mounts of a service's block. A dns signer's resolve from the
// signer-only home, outside the vault tree, and every other service's from the scoped
// vault home and the vault home (sidecar DESIGN §12.6's keys, owner decision 809), so
// the current ZSK reaches no whole-vault mount. A ZSK file named by any service but a
// signer is refused, the loader's rule again for a unit written by hand or left from an
// older config. The tlsedge may start before its public charge keys are there.
func serviceSecretMountArgs(warpSettings *WarpSettings, env string, service string, secretFiles []string) ([]string, error) {
	for _, secretFile := range secretFiles {
		if !services.MayMountSecretFile(service, secretFile) {
			return nil, fmt.Errorf("service %q cannot mount the zone's signing key file %q", service, secretFile)
		}
	}
	if services.IsDnsSignerService(service) {
		return scopedSecretMountArgs("", warpSettings.RequireSignerVaultHome(), env, secretFiles)
	}
	optionalSecretFiles := []string{}
	if service == "tlsedge" {
		optionalSecretFiles = append(optionalSecretFiles, oauthChargePublicJwksFileName)
	}
	return scopedSecretMountArgs(warpSettings.RequireScopedVaultHome(), warpSettings.RequireVaultHome(), env, secretFiles, optionalSecretFiles...)
}

// The run mount of a service's block (sidecar DESIGN §19.5's W12): the host's run
// directory at target, where the dns signer binds its socket and connect's blocks
// reach it. Read-write, since the signer makes its socket there. Only a service
// services.MayMountRun names gets it, the loader's rule again for a hand-written unit.
func runMountArgs(warpSettings *WarpSettings, service string, runMountMode string, target string) ([]string, error) {
	switch runMountMode {
	case "", MOUNT_MODE_NO:
		return []string{}, nil
	case MOUNT_MODE_YES:
	default:
		return nil, fmt.Errorf("run mount mode must be one of: %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO)
	}
	if !services.MayMountRun(service) {
		return nil, fmt.Errorf("service %q cannot mount the run directory; only %s and the dns signers may", service, services.ConnectService)
	}
	return []string{
		"--mount",
		fmt.Sprintf("type=bind,source=%s,target=%s", warpSettings.RequireRunHome(), target),
	}, nil
}

// containerLogArgs selects host-managed journal collection and a parseable,
// stable stream identity without exposing Docker's control API.
func containerLogArgs(env string, service string, block string) []string {
	return []string{
		"--log-driver=journald",
		"--log-opt", fmt.Sprintf("tag=warp|%s|%s|%s", env, service, block),
	}
}

func (self *RunWorker) Run() {
	// on start, deploy the latest version and start the watcher loop

	self.quitEvent = warp.NewEvent()

	closeFn := self.quitEvent.SetOnSignals(syscall.SIGQUIT, syscall.SIGTERM)
	defer closeFn()

	announceRunEnter()
	defer announceRunExit()
	defer func() {
		// Retirement commands observe quit and join before the worker exits.
		if self.pendingDeployment != nil && self.pendingDeployment.done != nil {
			<-self.pendingDeployment.done
		}
		if self.orphanDrain != nil {
			<-self.orphanDrain
		}
	}()

	initNetwork := func() {
		// enable policy routing
		if self.service == "lb" && self.routingTable != nil {
			self.reconcileRoutingTableIfDue(time.Now())
		}
		self.initBlockRedirect()
	}

	initNetwork()
	self.startSwitches(self.quitEvent.Ctx)
	if self.hasDaemon() && self.hostNetworking {
		if err := self.reconcileOrphanedServiceBlockContainers(true); err != nil {
			// Reconciliation is deliberately fail-safe: a discovery/parsing error
			// must never stop the container that might still own live DNAT. The
			// normal deployment loop remains available and reports port pressure.
			Err.Printf("Could not reconcile orphaned running containers: %s\n", err)
		}
	}

	// self.deployedVersion = nil
	// self.deployedConfigVersion = nil

	if self.isRoutingOnlyLb() {
		// The routing unit of a transparent interface: no lb runs there and
		// the interface is not an lb block, so there is no version to poll or
		// container to deploy. It only keeps the interface's routing table,
		// policy rules and masquerade in place for the services behind it.
		// An lb_alt interface's unit is routing-only too, since connect owns
		// the interface's public ports; from its start it also keeps the
		// interface's split across connect's blocks, and retires the
		// interface's nginx once the split is in place (lbalt_worker.go).
		self.reconcileLbAltWorkerInterface()
		reconcileRoutingTableUntilQuit(self.quitEvent.WaitForSet, self.routingOnlyReconcile())
	} else {
		// watch for new versions until killed
		for !self.quitEvent.IsSet() {
			// A carrier or networkd cycle can remove policy routes and rules
			// without stopping this long-lived non-transparent LB worker. Replay
			// the same idempotent reconciliation used by transparent LBs while
			// retaining ordinary version polling.
			self.reconcileRoutingTableIfDue(time.Now())
			// an lb back on nginx retries removing its interface's lb_alt split
			self.retryLbAltWorkerSplitRemovalIfDue(time.Now())

			self.retryOrphanedRetirements()
			if self.pendingCandidateCleanup != "" {
				if err := self.retirements.run(self.quitEvent.Ctx, self.pendingCandidateCleanup, KillTimeout); err != nil {
					Err.Printf("Failed candidate cleanup remains incomplete: %s\n", err)
					self.quitEvent.WaitForSet(self.getRunPollSettings().pollTimeout)
					continue
				}
				self.pendingCandidateCleanup = ""
			}
			if self.pendingDeployment != nil {
				if err := self.completePendingDeployment(false); err == nil {
					Err.Printf("Deploy success version=%s, configVersion=%s; old-container retirement complete\n", self.deployedVersion, self.deployedConfigVersion)
					announceRunSuccess()
					self.prune()
				} else if !errors.Is(err, errRetirementPending) {
					Err.Printf("Deploy retirement fail version=%s, configVersion=%s: %s\n", self.deployedVersion, self.deployedConfigVersion, err)
					announceRunFail()
				}
				self.quitEvent.WaitForSet(self.getRunPollSettings().pollTimeout)
				continue
			}
			// a connect block on an lb_alt host keeps its chains on its deployed
			// generation between deploys (lbalt_worker.go)
			self.refreshLbAltWorkerChainsIfDue(time.Now())

			latestVersion, latestConfigVersion, err := self.getLatestVersion()

			var deployable bool

			if err != nil {
				Err.Printf("Polled latest version error: %s\n", err)
				deployable = false
			} else {
				pollLine := fmt.Sprintf("Polled latest versions: %s, %s", latestVersion, latestConfigVersion)
				if self.polledVersionsLog.shouldLog(pollLine, time.Now()) {
					Err.Printf("%s\n", pollLine)
				}
				deployable = func() bool {
					switch self.configMountMode {
					case MOUNT_MODE_NO, MOUNT_MODE_ROOT:
						// the config version is not needed
						if latestVersion == nil {
							return false
						}
						if self.deployedVersion == nil || *self.deployedVersion != *latestVersion {
							return true
						}
					default:
						if latestVersion == nil {
							return false
						}
						if latestConfigVersion == nil {
							return false
						}
						if self.deployedVersion == nil || *self.deployedVersion != *latestVersion {
							return true
						}
						if self.deployedConfigVersion == nil || *self.deployedConfigVersion != *latestConfigVersion {
							if !self.holdsConfigVersion(latestConfigVersion) {
								return true
							}
							// held: the block takes this config with its next
							// service deploy; a missing container still deploys
						}
					}
					if self.hasDaemon() {
						containerIds, err := self.findServiceBlockContainersWithVersion(self.deployedVersion)
						if err != nil {
							Err.Printf("Could not poll running service block container, err = %s\n", err)
							return false
						}
						if err := self.reconcileDuplicateVersionRedirectRules(containerIds, time.Now()); err != nil {
							Err.Printf("Could not reconcile duplicate-version redirects: %s\n", err)
						}
						// deploy if the container is not running
						return len(containerIds) == 0
					}
					return false
				}()
			}
			if deployable && self.pullSpaceWait.holds(latestVersion, time.Now()) {
				deployable = false
			}

			if deployable {
				// deploy new version
				previousVersion := self.deployedVersion
				previousConfigVersion := self.deployedConfigVersion
				self.deployedVersion = latestVersion
				self.deployedConfigVersion = latestConfigVersion

				Err.Printf("Deploy version=%s, configVersion=%s\n", self.deployedVersion, self.deployedConfigVersion)
				keepVersion := func() bool {
					announceRunStart()
					// do not recover() errors from `deploy()`
					// the expected behavior on error is to exit the run worker
					// the control launcher should restart the run worker
					err := self.deploy()
					if err != nil {
						if errors.Is(err, errDeploymentTargetChanged) {
							Err.Printf("Deploy deferred: selected service/config changed before candidate start\n")
							return false
						}
						var retirementErr *deploymentRetirementError
						if errors.As(err, &retirementErr) {
							Err.Printf("Deploy promoted version=%s, configVersion=%s: %s\n", self.deployedVersion, self.deployedConfigVersion, err)
							if !errors.Is(err, errRetirementPending) {
								announceRunFail()
							}
							// The pending owner retries retirement, retaining this
							// generation instead of starting another candidate.
							return true
						}
						Err.Printf("Deploy fail version=%s, configVersion=%s: %s\n", self.deployedVersion, self.deployedConfigVersion, err)
						self.pullSpaceWait.deployFailed(self.deployedVersion, err, time.Now())
						announceRunFail()
						// at this point, the previous version is still running
						return false
					} else {
						Err.Printf("Deploy success version=%s, configVersion=%s\n", self.deployedVersion, self.deployedConfigVersion)
						announceRunSuccess()
						return true
					}
				}()
				if !keepVersion {
					self.deployedVersion = previousVersion
					self.deployedConfigVersion = previousConfigVersion
				}
				// else try to deploy again

				// prune stopped containers
				// this may not catch the draining containers from this epoch
				// it runs after each deploy to bound the number of stopped containers
				self.prune()
			} else if latestVersion == nil {
				announceRunWaitForVersion()
			} else if self.needsConfigVersion() && latestConfigVersion == nil {
				announceRunWaitForConfig()
			}

			self.quitEvent.WaitForSet(self.getRunPollSettings().pollTimeout)
		}
	}

	Err.Printf("Run worker stop.")
}

func reconcileRoutingTableUntilQuit(waitForQuit func(time.Duration) bool, reconcile func()) {
	for !waitForQuit(RoutingTableReconcileTimeout) {
		if reconcile != nil {
			reconcile()
		}
	}
}

func (self *RunWorker) reconcileRoutingTableIfDue(now time.Time) {
	if self.service != "lb" || self.routingTable == nil {
		self.nextRoutingTableReconcile = time.Time{}
		return
	}
	if !self.nextRoutingTableReconcile.IsZero() && now.Before(self.nextRoutingTableReconcile) {
		return
	}
	self.initRoutingTable()
	self.nextRoutingTableReconcile = now.Add(RoutingTableReconcileTimeout)
}

func (self *RunWorker) getRunPollSettings() *runPollSettings {
	if self.pollSettings != nil {
		return self.pollSettings
	}
	return defaultRunPollSettings()
}

func (self *RunWorker) hasDaemon() bool {
	switch self.service {
	case "config-updater":
		return false
	default:
		return true
	}
}

func (self *RunWorker) needsConfigVersion() bool {
	switch self.configMountMode {
	case MOUNT_MODE_NO, MOUNT_MODE_ROOT:
		return false
	default:
		return true
	}
}

// service version, config version
func (self *RunWorker) getLatestVersion() (latestVersion *semver.Version, latestConfigVersion *semver.Version, returnErr error) {

	v, err := self.dynamoClient.GetLatestVersion(context.Background(), self.env, self.service, self.block)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to get latest version: %w", err)
	}

	// the run loop logs the polled versions (polledVersionsLog), not every read
	latestVersion, err = semver.NewVersion(v)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to parse latest version: %w", err)
	}

	if !self.needsConfigVersion() {
		return
	}

	entries, err := os.ReadDir(self.warpState.warpSettings.RequireConfigHome())
	if err != nil {
		returnErr = err
		return
	}

	latestConfigVersion = latestCompletedConfigVersion(entries)

	return
}

// latestCompletedConfigVersion selects only atomically published config
// directories. config-updater copies a version into <version>.tmp before
// renaming it to <version>; the staging name is itself valid semver build
// metadata, so including it can race the rename and mount an incomplete or
// already-renamed directory. Other build metadata remains valid.
func latestCompletedConfigVersion(entries []os.DirEntry) *semver.Version {
	configVersions := []semver.Version{}
	for _, entry := range entries {
		if !entry.IsDir() || isConfigUpdaterStagingVersion(entry.Name()) {
			continue
		}
		if version, err := semver.NewVersion(entry.Name()); err == nil {
			configVersions = append(configVersions, *version)
		}
	}
	semverSortWithBuild(configVersions)
	if len(configVersions) == 0 {
		return nil
	}
	return &configVersions[len(configVersions)-1]
}

func isConfigUpdaterStagingVersion(name string) bool {
	if !strings.HasSuffix(name, configUpdaterStagingSuffix) {
		return false
	}
	_, err := semver.NewVersion(strings.TrimSuffix(name, configUpdaterStagingSuffix))
	return err == nil
}

// configUpdaterFile sits at the root of a config version when the
// config-updater was built with `warpctl build --config_restart=no` (see the
// config-updater Makefile). Services never see it: they resolve config files
// by name.
const configUpdaterFile = "config-updater.yml"

type configUpdaterSettings struct {
	// Restart false asks the run worker not to restart a running service for
	// this config version; the block takes it at its next service deploy.
	// Absent, the version restarts services, as every config version has.
	Restart *bool `yaml:"restart"`
}

// configVersionRestart reads whether a config version may restart running
// services. Only an explicit `restart: false` withholds the restart: a missing
// or unreadable file keeps the behavior every config version has had, and the
// error says why.
func configVersionRestart(configHome string, version *semver.Version) (bool, error) {
	path := filepath.Join(configHome, version.String(), configUpdaterFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	} else if err != nil {
		return true, err
	}
	var settings configUpdaterSettings
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return true, fmt.Errorf("%s: %w", path, err)
	}
	return settings.Restart == nil || *settings.Restart, nil
}

// holdConfigVersion decides whether a running service keeps its current config
// when a newer config version says `restart: false`. Such a version restarts
// no running block, whatever its build stamp: the block takes the config at
// its next service deploy, which mounts the newest config on the host. The one
// exception is a block running exactly the config's version. Only the release
// that published the config deploys that version, so the block's deploy landed
// before config-updater copied the config onto this host, and it restarts once
// to finish that deploy with the release's config.
//
// Version order is not a signal: a hand-deployed build stamps newer than the
// nightly config, and `deploy --only-older` then skips it, so an order rule
// restarts it for every config the nightly pushes. With no running version
// there is nothing to hold.
func holdConfigVersion(deployedVersion *semver.Version, latestConfigVersion *semver.Version, restart bool) bool {
	if restart || deployedVersion == nil || latestConfigVersion == nil {
		return false
	}
	return *deployedVersion != *latestConfigVersion
}

// holdsConfigVersion applies holdConfigVersion to this block and logs the
// hold once per config version.
func (self *RunWorker) holdsConfigVersion(latestConfigVersion *semver.Version) bool {
	restart, err := configVersionRestart(self.warpState.warpSettings.RequireConfigHome(), latestConfigVersion)
	if err != nil {
		Err.Printf("Config version %s: cannot read %s, restarting as usual: %s\n", latestConfigVersion, configUpdaterFile, err)
	}
	hold := holdConfigVersion(self.deployedVersion, latestConfigVersion, restart)
	if !hold {
		self.heldConfigVersion = nil
		return false
	}
	if self.heldConfigVersion == nil || *self.heldConfigVersion != *latestConfigVersion {
		self.heldConfigVersion = latestConfigVersion
		Err.Printf(
			"Config version %s has restart: false; keeping version=%s on configVersion=%s until the next deploy\n",
			latestConfigVersion,
			self.deployedVersion,
			self.deployedConfigVersion,
		)
	}
	return true
}

// The block's running containers of version: the run loop's one listing per
// pass between deploys, which finds a container that exited. It asks the
// Docker Engine API (docker_engine.go) and starts no process. When the API
// fails, or the worker has no engine, the pass lists with `docker ps`, as the
// loop always did, so the loop still finds the container.
func (self *RunWorker) findServiceBlockContainersWithVersion(version *semver.Version) ([]string, error) {
	containerNamePrefix := fmt.Sprintf(
		"%s-%s-%s-%s-",
		self.env,
		self.service,
		self.block,
		convertVersionToDocker(version.String()),
	)

	if self.dockerEngine != nil {
		containerIds, err := self.findRunningContainersFromEngine(containerNamePrefix)
		if err == nil {
			if self.dockerEngineFailed {
				self.dockerEngineFailed = false
				Err.Printf("Docker engine listing recovered\n")
			}
			if len(containerIds) == 0 {
				return nil, nil
			}
			return containerIds, nil
		}
		if self.quitEvent != nil && self.quitEvent.IsSet() {
			return nil, err
		}
		if !self.dockerEngineFailed {
			self.dockerEngineFailed = true
			Err.Printf("Docker engine listing failed; listing with docker ps until it recovers: %s\n", err)
		}
	}

	psCmd := docker(
		"ps",
		"-f", containerNamePrefixFilter(containerNamePrefix),
		"--format", "{{.ID}}",
	)
	out, err := psCmd.Output()
	if err != nil {
		return nil, err
	}

	outStr := strings.TrimSpace(string(out))
	if outStr == "" {
		return nil, nil
	}

	containerIds := []string{}
	for _, containerIdStr := range strings.Split(outStr, "\n") {
		containerId := strings.TrimSpace(containerIdStr)
		containerIds = append(containerIds, containerId)
	}

	return containerIds, nil
}

// The running containers named with containerNamePrefix, from the worker's
// engine, within the poll settings' engine timeout. The worker's quit ends the
// request.
func (self *RunWorker) findRunningContainersFromEngine(containerNamePrefix string) ([]string, error) {
	ctx := context.Background()
	if self.quitEvent != nil {
		ctx = self.quitEvent.Ctx
	}
	if timeout := self.getRunPollSettings().dockerEngineTimeout; 0 < timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return self.dockerEngine.runningContainerIds(ctx, containerNamePrefixPattern(containerNamePrefix))
}

func (self *RunWorker) findServiceBlockContainers(includeStopped bool) ([]string, error) {
	containerNamePrefix := fmt.Sprintf(
		"%s-%s-%s-",
		self.env,
		self.service,
		self.block,
	)

	args := []string{}
	if includeStopped {
		// Disabling restart may have failed while retiring a predecessor.
		args = append(args, "-a")
	}
	args = append(args,
		"-f", containerNamePrefixFilter(containerNamePrefix),
		"--format", "{{.ID}}",
	)
	psCmd := docker("ps", args...)
	out, err := retirementCommandOutput(self.retirementContext(), psCmd)
	if err != nil {
		return nil, err
	}

	outStr := strings.TrimSpace(string(out))
	if outStr == "" {
		return nil, nil
	}

	containerIds := []string{}
	for _, containerIdStr := range strings.Split(outStr, "\n") {
		containerId := strings.TrimSpace(containerIdStr)
		containerIds = append(containerIds, containerId)
	}

	return containerIds, nil
}

// Docker interprets name filters as unanchored regular expressions. Anchor and
// quote the prefix so block g1 cannot discover and drain block g10.
func containerNamePrefixFilter(containerNamePrefix string) string {
	return "name=" + containerNamePrefixPattern(containerNamePrefix)
}

// The name filter's pattern (containerNamePrefixFilter), as the Docker Engine
// API takes it.
func containerNamePrefixPattern(containerNamePrefix string) string {
	return "^/" + regexp.QuoteMeta(containerNamePrefix)
}

func containerEnvValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, value := range env {
		if strings.HasPrefix(value, prefix) {
			return strings.TrimPrefix(value, prefix), true
		}
	}
	return "", false
}

func containerWarpServicePorts(container *Container) (map[int]int, error) {
	if container == nil || container.Config == nil {
		return nil, errors.New("container inspect omitted Config")
	}
	warpPorts, ok := containerEnvValue(container.Config.Env, "WARP_PORTS")
	if !ok {
		return nil, errors.New("container inspect omitted WARP_PORTS")
	}
	servicePorts := map[int]int{}
	if warpPorts == "" {
		return servicePorts, nil
	}
	for _, portPair := range strings.Split(warpPorts, ",") {
		parts := strings.SplitN(portPair, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid WARP_PORTS entry %q", portPair)
		}
		servicePort, serviceErr := strconv.Atoi(parts[0])
		internalPort, internalErr := strconv.Atoi(parts[1])
		if serviceErr != nil || internalErr != nil || servicePort < 1 || 65535 < servicePort || internalPort < 1 || 65535 < internalPort {
			return nil, fmt.Errorf("invalid WARP_PORTS entry %q", portPair)
		}
		if prior, ok := servicePorts[servicePort]; ok && prior != internalPort {
			return nil, fmt.Errorf("WARP_PORTS has conflicting targets for service port %d", servicePort)
		}
		servicePorts[servicePort] = internalPort
	}
	return servicePorts, nil
}

func (self *RunWorker) inspectServiceBlockContainers(containerIds []string) (ContainerList, error) {
	if len(containerIds) == 0 {
		return nil, nil
	}
	inspectCmd := docker("inspect", containerIds...)
	// the output is each container's environment, which stays out of the log
	out, err := outAndLogWithoutOutput(inspectCmd)
	if err != nil {
		return nil, err
	}
	var containers ContainerList
	if err := json.Unmarshal(out, &containers); err != nil {
		return nil, err
	}
	return containers, nil
}

// Returns the internal host ports allocated to this service block. Keeping the
// filter in one place prevents reconciliation from touching another block's
// rules in the shared host network namespace.
func (self *RunWorker) configuredInternalPorts() (map[int]bool, error) {
	if self.portBlocks == nil {
		return nil, errors.New("missing port blocks")
	}
	configuredInternalPorts := map[int]bool{}
	for _, internalPorts := range self.portBlocks.externalsToInternals {
		for _, internalPort := range internalPorts {
			configuredInternalPorts[internalPort] = true
		}
	}
	return configuredInternalPorts, nil
}

// Converts one `iptables -S` chain listing into exact delete arguments for
// DNAT targets in this block's pool that have no live socket. Unknown and
// malformed rules are retained so recovery always fails closed.
func unownedRedirectDeleteArgs(
	listing string,
	chainName string,
	configuredInternalPorts map[int]bool,
	listeningInternalPorts map[int]bool,
) [][]string {
	deleteArgs := [][]string{}
	for _, line := range strings.Split(listing, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "-A" || fields[1] != chainName {
			continue
		}
		isDnat := false
		destination := ""
		for i := 2; i < len(fields); i++ {
			switch fields[i] {
			case "-j":
				if i+1 < len(fields) && fields[i+1] == "DNAT" {
					isDnat = true
				}
			case "--to-destination":
				if i+1 < len(fields) {
					destination = fields[i+1]
				}
			}
		}
		if !isDnat || destination == "" {
			continue
		}
		destinationAddrPort, err := netip.ParseAddrPort(destination)
		if err != nil {
			continue
		}
		internalPort := int(destinationAddrPort.Port())
		if !configuredInternalPorts[internalPort] || listeningInternalPorts[internalPort] {
			continue
		}
		args := []string{"-t", "nat", "-D", chainName}
		args = append(args, fields[2:]...)
		deleteArgs = append(deleteArgs, args)
	}
	return deleteArgs
}

// Removes only rules whose pool target has no live socket. Docker still calls
// a container running while `docker stop -t 3600` waits for its graceful
// shutdown, but nginx closes its listening sockets at the start of that wait.
// Treating container state as ownership retains a dead-first DNAT target for
// up to an hour. Socket discovery is the data-plane authority used by port
// allocation and stale-conntrack cleanup too.
func (self *RunWorker) pruneUnownedRedirectRules(listeningInternalPorts map[int]bool) error {
	configuredInternalPorts, err := self.configuredInternalPorts()
	if err != nil {
		return err
	}
	if len(configuredInternalPorts) != 0 && len(listeningInternalPorts) == 0 {
		return errors.New("running containers have no live configured internal ports")
	}

	chainName := self.iptablesChainName()
	for _, networkConfig := range self.getNetworkConfigs() {
		out, err := sudo2(
			networkConfig.iptablesCommand,
			"-t", "nat", "-S", chainName,
		).Output()
		if err != nil {
			return fmt.Errorf("inspect %s redirect rules: %w", networkConfig.iptablesCommand[0], err)
		}
		deleteArgs := unownedRedirectDeleteArgs(
			string(out),
			chainName,
			configuredInternalPorts,
			listeningInternalPorts,
		)
		for _, args := range deleteArgs {
			Err.Printf("Removing DNAT target with no live socket: %s\n", strings.Join(args, " "))
			if err := runAndLog(sudo2(networkConfig.iptablesCommand, args...)); err != nil {
				return fmt.Errorf("remove unowned %s redirect: %w", networkConfig.iptablesCommand[0], err)
			}
		}
	}
	return nil
}

// A controller restart deliberately deploys the target again on an alternate
// port before draining the already-running same-version container. The old
// nginx can close its listener at the start of `docker stop -t 3600` while
// Docker continues to report both containers as running. Recheck only during
// that duplicate-version overlap, at a bounded cadence, so the dead target is
// removed without imposing a host-wide netstat scan on every normal poll.
func (self *RunWorker) reconcileDuplicateVersionRedirectRules(containerIds []string, now time.Time) error {
	if !self.hostNetworking {
		self.nextDuplicateRedirectReconcile = time.Time{}
		return nil
	}
	if len(containerIds) <= 1 {
		// A graceful-stop container can close its listener immediately after
		// the last bounded overlap scan, then disappear from Docker before the
		// next poll. Run one final socket-authoritative reconciliation on that
		// duplicate -> single transition; otherwise its now-dead first DNAT
		// rule survives forever because ordinary single-container polls skip
		// the host-wide socket inventory.
		overlapObserved := !self.nextDuplicateRedirectReconcile.IsZero()
		self.nextDuplicateRedirectReconcile = time.Time{}
		if !overlapObserved {
			return nil
		}
		listeningInternalPorts, err := self.findOccupiedPorts()
		if err != nil {
			return fmt.Errorf("discover final duplicate-version redirect listeners: %w", err)
		}
		return self.pruneUnownedRedirectRules(listeningInternalPorts)
	}
	if !self.nextDuplicateRedirectReconcile.IsZero() && now.Before(self.nextDuplicateRedirectReconcile) {
		return nil
	}
	self.nextDuplicateRedirectReconcile = now.Add(DuplicateRedirectReconcileInterval)

	listeningInternalPorts, err := self.findOccupiedPorts()
	if err != nil {
		return fmt.Errorf("discover duplicate-version redirect listeners: %w", err)
	}
	return self.pruneUnownedRedirectRules(listeningInternalPorts)
}

// activeRedirectInternalPorts returns only current-pool internal ports that
// the block's live DNAT chain references. A partially transitioned chain may
// legitimately reference more than one container, so every matching owner is
// protected by restart reconciliation.
func (self *RunWorker) activeRedirectInternalPorts() (map[int]bool, error) {
	configuredInternalPorts, err := self.configuredInternalPorts()
	if err != nil {
		return nil, err
	}

	activeInternalPorts, err := self.poolChainTargetPorts(configuredInternalPorts)
	if err != nil {
		return nil, err
	}
	// A connect block's lb_alt block chains point its interfaces' public flows
	// at its generations too. A container they still reference is a live owner
	// (LBALT.md §4.7), even when the worker stopped between switching its pool
	// chain and its block chains.
	lbAltTargetPorts, err := self.lbAltChainTargetPorts(configuredInternalPorts)
	if err != nil {
		return nil, err
	}
	for internalPort := range lbAltTargetPorts {
		activeInternalPorts[internalPort] = true
	}
	return activeInternalPorts, nil
}

// The configured internal ports the block's own chain (iptablesChainName)
// DNATs to, in each family it has: the pool rules a cutover writes, and on an
// lb unit the public rules scoped to its interface. The chain keeps pointing
// at a committed generation that died until a cutover moves it.
func (self *RunWorker) poolChainTargetPorts(configuredInternalPorts map[int]bool) (map[int]bool, error) {
	targetPorts := map[int]bool{}
	dnatDestination := regexp.MustCompile(`^\s*DNAT\s+.*\bto:(\S+)\s*$`)
	chainName := self.iptablesChainName()
	for _, networkConfig := range self.getNetworkConfigs() {
		out, err := sudo2(
			networkConfig.iptablesCommand,
			"-t", "nat", "-L", chainName, "-n",
		).Output()
		if err != nil {
			return nil, fmt.Errorf("inspect %s active DNAT: %w", networkConfig.iptablesCommand[0], err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			groups := dnatDestination.FindStringSubmatch(line)
			if groups == nil {
				continue
			}
			destination, err := netip.ParseAddrPort(groups[1])
			if err != nil {
				continue
			}
			internalPort := int(destination.Port())
			if configuredInternalPorts[internalPort] {
				targetPorts[internalPort] = true
			}
		}
	}
	return targetPorts, nil
}

func selectOrphanedServiceBlockContainers(
	containers ContainerList,
	activeInternalPorts map[int]bool,
) ([]string, error) {
	if len(containers) <= 1 {
		return nil, nil
	}
	if len(activeInternalPorts) == 0 {
		return nil, errors.New("live DNAT chain has no active internal target")
	}

	protected := map[string]bool{}
	for _, container := range containers {
		if container == nil || container.ContainerId == "" {
			return nil, errors.New("container inspect omitted Id")
		}
		servicePorts, err := containerWarpServicePorts(container)
		if err != nil {
			return nil, fmt.Errorf("container %s: %w", container.ContainerId, err)
		}
		for _, internalPort := range servicePorts {
			if activeInternalPorts[internalPort] {
				protected[container.ContainerId] = true
				break
			}
		}
	}
	if len(protected) == 0 {
		activePorts := maps.Keys(activeInternalPorts)
		slices.Sort(activePorts)
		return nil, fmt.Errorf("no running container owns active DNAT target(s) %v", activePorts)
	}

	orphaned := []string{}
	for _, container := range containers {
		if !protected[container.ContainerId] {
			orphaned = append(orphaned, container.ContainerId)
		}
	}
	slices.Sort(orphaned)
	return orphaned, nil
}

// A worker can exit while an asynchronous old-generation drain is in flight.
// Older code also launched failed-candidate cleanup in a goroutine immediately
// before the control launcher restarted the process. Reconcile that inherited
// state before allocating: preserve every container referenced by live DNAT
// and resume a graceful drain for the unreferenced same-block containers.
// A full lb_alt pool can need the same drain after an abandoned promotion.
func (self *RunWorker) reconcileOrphanedServiceBlockContainers(startup bool) error {
	containerIds, err := self.findServiceBlockContainers(startup)
	if err != nil || len(containerIds) == 0 {
		return err
	}
	containers, err := self.inspectServiceBlockContainers(containerIds)
	if err != nil {
		return err
	}
	if startup {
		listeningInternalPorts, err := self.findOccupiedPorts()
		if err != nil {
			return fmt.Errorf("discover live redirect listeners: %w", err)
		}
		if err := self.pruneUnownedRedirectRules(listeningInternalPorts); err != nil {
			return err
		}
		if len(containerIds) == 1 {
			return nil
		}
	}
	owners := func() (map[int]bool, []string, error) {
		activePorts, err := self.activeRedirectInternalPorts()
		if err != nil {
			return nil, nil, err
		}
		orphaned, err := selectOrphanedServiceBlockContainers(containers, activePorts)
		return activePorts, orphaned, err
	}
	activePorts, orphanedContainerIds, err := owners()
	if err != nil {
		return err
	}
	if len(orphanedContainerIds) == 0 && !startup {
		// A partial public-chain write can leave every slot referenced.
		// Only the verified pool owner can take back those public flows.
		restored, err := self.restoreLbAltPoolOwner(containers, activePorts)
		if err != nil || !restored {
			return err
		}
		_, orphanedContainerIds, err = owners()
		if err != nil {
			return err
		}
	}
	if len(orphanedContainerIds) == 0 {
		return nil
	}
	Err.Printf(
		"Reconciling %d orphaned running container(s); preserving %d live-DNAT owner(s)\n",
		len(orphanedContainerIds),
		len(containers)-len(orphanedContainerIds),
	)
	done := make(chan error, 1)
	self.orphanDrain = done
	go func() { done <- self.drainContainers(orphanedContainerIds) }()
	return nil
}

// Startup retirement is independent of candidate warmup. Failed IDs stay in
// the block's owner even when the container stopped before restart was disabled.
func (self *RunWorker) retryOrphanedRetirements() {
	if self.orphanDrain == nil {
		return
	}
	select {
	case err := <-self.orphanDrain:
		self.orphanDrain = nil
		if err != nil {
			ids := self.retirements.pendingIds()
			done := make(chan error, 1)
			self.orphanDrain = done
			go func() { done <- self.drainContainers(ids) }()
		}
	default:
	}
}

func (self *RunWorker) getNetworkConfigs() []*NetworkConfig {
	var dockerNetwork *DockerNetwork
	if self.dockerNetwork != nil {
		dockerNetwork = self.dockerNetwork
	} else {
		dockerNetwork = self.servicesDockerNetwork
	}
	return getNetworkConfigs(self.routingTable, dockerNetwork)
}

func (self *RunWorker) initRoutingTable() {
	// ** important: restarting warpctl should not interrupt running services **
	// this does not remove routes/tables or rules to avoid interrupting running services
	// instead missing rules are added
	self.refreshMissingRoutingTableIpv6()

	tableNumberStr := strconv.Itoa(self.routingTable.tableNumber)

	// The table is listed once per family, and a route already in place as
	// replace writes it is not written again (run_policy_routes.go): on a
	// converged host the reconcile writes no route. When a listing fails,
	// every route of its family is written, as before.
	tableListings := map[bool]*string{}
	keepRoute := func(ipCommand []string, ipv6 bool, route policyRoute) {
		listing, listed := tableListings[ipv6]
		if !listed {
			if out, err := sudo2(ipCommand, "route", "show", "table", tableNumberStr).Output(); err == nil {
				outStr := string(out)
				listing = &outStr
			}
			tableListings[ipv6] = listing
		}
		if listing != nil && policyRouteListed(*listing, route, ipv6) {
			return
		}
		runAndLog(sudo2(ipCommand, route.replaceArgs(tableNumberStr)...))
	}

	// services is always via ipv4
	// lb listens to incoming on both ipv4 and ipv6

	keepRoute([]string{"ip"}, false, policyRoute{
		destination: self.servicesDockerNetwork.ipv4.interfaceSubnet,
		device:      self.servicesDockerNetwork.ipv4.interfaceName,
		source:      self.servicesDockerNetwork.ipv4.interfaceIp,
	})

	for _, networkConfig := range self.getNetworkConfigs() {
		if networkConfig.routingTable == nil || networkConfig.dockerNetwork == nil {
			continue
		}

		keepRoute(networkConfig.ipCommand, networkConfig.ipv6, policyRoute{
			destination: networkConfig.routingTable.interfaceSubnet,
			device:      networkConfig.routingTable.interfaceName,
			source:      networkConfig.routingTable.interfaceIp,
		})
		keepRoute(networkConfig.ipCommand, networkConfig.ipv6, policyRoute{
			destination: networkConfig.dockerNetwork.interfaceSubnet,
			device:      networkConfig.dockerNetwork.interfaceName,
			source:      networkConfig.dockerNetwork.interfaceIp,
		})
		defaultRoute := policyRoute{
			destination: "default",
			gateway:     networkConfig.routingTable.interfaceGateway,
			device:      networkConfig.routingTable.interfaceName,
		}
		if out, err := sudo2(
			networkConfig.ipCommand, "route", "show", "table", "main", "default",
		).Output(); err == nil {
			if gateway, ok := defaultGatewayForInterface(string(out), networkConfig.routingTable.interfaceName); ok {
				defaultRoute.gateway = gateway
			}
		}
		keepRoute(networkConfig.ipCommand, networkConfig.ipv6, defaultRoute)

		// add a masq for the interface
		// this is not needed for ipv4 if there is a gateway router applying a masq, but do it anyway
		masqCmd := func(op string) *exec.Cmd {
			cmd := sudo2(
				networkConfig.iptablesCommand, "-t", "nat", op, "POSTROUTING",
				"-o", networkConfig.routingTable.interfaceName,
				"-j", "MASQUERADE",
			)
			return cmd
		}
		if err := runAndLog(masqCmd("-C")); err != nil {
			if err := runAndLog(masqCmd("-A")); err != nil {
				panic(err)
			}
		}

		// ip rule list table <table>
		/*
		   32737:  from 172.19.0.0/16 lookup warp1
		   32738:  from 192.168.208.1 lookup warp1
		   32739:  from 172.19.0.0/16 lookup warp1
		   32740:  from 192.168.208.1 lookup warp1
		*/
		ipRuleFromLookups := map[string]string{}
		if out, err := sudo2(
			networkConfig.ipCommand, "rule", "list", "table", tableNumberStr,
		).Output(); err == nil {
			ruleRegex := regexp.MustCompile("^\\s*.*\\s+from\\s+(\\S+)\\s+lookup\\s+(\\S+)\\s*$")
			for _, line := range strings.Split(string(out), "\n") {
				if groups := ruleRegex.FindStringSubmatch(line); groups != nil {
					from := groups[1]
					// `ip rule list table X` shows lookup table names not numbers
					tableName := groups[2]
					ipRuleFromLookups[from] = tableName
				}
			}
		}

		// lookup to the table for packets from these sources:
		// - interface ip (sockets bound to the interface)
		// - docker interface subnet (sockets in docker containers in the network)
		for _, from := range []string{
			networkConfig.routingTable.interfaceIp,
			networkConfig.dockerNetwork.interfaceSubnet,
		} {
			if tableName, ok := ipRuleFromLookups[from]; !ok || tableName != self.routingTable.tableName {
				runAndLog(sudo2(
					networkConfig.ipCommand, "rule", "add",
					"from", from,
					"table", tableNumberStr,
				))
			}
		}

		if 0 < self.fwMark {
			/*
				0:	from all lookup local
				32765:	from all fwmark 0x64 lookup warp100
				32766:	from all lookup main
				32767:	from all lookup default
			*/
			ipFwMarkFromLookups := map[int]string{}
			if out, err := sudo2(
				networkConfig.ipCommand, "rule", "list",
			).Output(); err == nil {
				ruleRegex := regexp.MustCompile("^\\s*.*\\s+from\\s+all\\s+fwmark\\s+(\\S+)\\s+lookup\\s+(\\S+)\\s*$")
				for _, line := range strings.Split(string(out), "\n") {
					if groups := ruleRegex.FindStringSubmatch(line); groups != nil {
						fwMarkStr := groups[1]
						// note base 0 detects the 0x prefix
						fwMark, err := strconv.ParseUint(fwMarkStr, 0, 32)
						if err == nil {
							// `ip rule list` shows lookup table names not numbers
							tableName := groups[2]
							ipFwMarkFromLookups[int(fwMark)] = tableName
						}
					}
				}
			}

			if tableName, ok := ipFwMarkFromLookups[self.fwMark]; !ok || tableName != self.routingTable.tableName {
				runAndLog(sudo2(
					networkConfig.ipCommand, "rule", "add",
					"fwmark", strconv.Itoa(self.fwMark),
					"table", tableNumberStr,
				))
			}
		}
	}
}

// refreshMissingRoutingTableIpv6 closes the boot-time Router Advertisement
// race. network-online.target can be reached after the required IPv4 address is
// configured but before the optional public IPv6 address arrives. A routing
// table parsed in that window used to remain IPv4-only forever because the
// periodic reconciler replayed the startup snapshot instead of consulting the
// interface again.
//
// Once discovered, the stable public IPv6 identity remains in the routing
// table and the ordinary replay-safe reconciliation restores its routes and
// rules after networkd restarts. A host intentionally configured without
// public IPv6 simply retries the cheap discovery on the next reconciliation.
func (self *RunWorker) refreshMissingRoutingTableIpv6() {
	if self.routingTable == nil || self.routingTable.getIpv6() != nil || self.routingTable.interfaceName == "" {
		return
	}

	load := self.networkInterfaces
	if load == nil {
		load = getNetworkInterfaces
	}
	_, ipv6Interfaces, err := load(self.routingTable.interfaceName)
	if err != nil {
		Err.Printf(
			"Could not refresh routing interface %s for IPv6: %s\n",
			self.routingTable.interfaceName,
			err,
		)
		return
	}
	switch len(ipv6Interfaces) {
	case 0:
		return
	case 1:
		self.routingTable.setIpv6(ipv6Interfaces[0])
		Err.Printf(
			"Routing interface %s acquired IPv6 %s; enabling IPv6 policy reconciliation\n",
			self.routingTable.interfaceName,
			ipv6Interfaces[0].interfaceIp,
		)
	default:
		Err.Printf(
			"Could not refresh routing interface %s for IPv6: found %d global addresses\n",
			self.routingTable.interfaceName,
			len(ipv6Interfaces),
		)
	}
}

func defaultGatewayForInterface(routes string, interfaceName string) (string, bool) {
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		gateway := ""
		device := ""
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				gateway = fields[i+1]
			case "dev":
				device = fields[i+1]
			}
		}
		if device == interfaceName {
			return gateway, true
		}
	}
	return "", false
}

func (self *RunWorker) iptablesChainName() string {
	// iptables target names are 28 chars max
	maxLen := 28

	maxServiceLen := 10
	var shortService string
	if len(self.service) <= maxServiceLen {
		shortService = self.service
	} else if parts := strings.Split(self.service, "-"); 1 < len(parts) && len(parts) <= maxServiceLen/2 {
		firstLetters := []string{}
		for _, part := range parts {
			if 0 < len(part) {
				firstLetters = append(firstLetters, part[:1])
			} else {
				firstLetters = append(firstLetters, "")
			}
		}
		shortService = strings.Join(firstLetters, "-")
	} else {
		shortService = self.service[:maxServiceLen]
	}

	var shortBlock string
	if self.service == "lb" {
		// use the interface name which is locally unique
		parts := strings.Split(self.block, "-")
		shortBlock = parts[len(parts)-1]
	} else {
		shortBlock = self.block
	}

	chainName := fmt.Sprintf(
		"WARP-%s-%s-%s",
		strings.ToUpper(self.env),
		strings.ToUpper(shortService),
		strings.ToUpper(shortBlock),
	)
	if maxLen < len(chainName) {
		panic(fmt.Sprintf("iptables chain name cannot exceed %d chars", maxLen))
	}
	return chainName
}

func (self *RunWorker) initBlockRedirect() {
	// ** important: restarting warpctl should not interrupt running services **
	// add rules if they do not already exists

	chainName := self.iptablesChainName()

	for _, networkConfig := range self.getNetworkConfigs() {
		// ignore errors
		runAndLog(sudo2(
			networkConfig.iptablesCommand, "-t", "nat", "-N", chainName,
		))

		// A host-networked service reaches its own children over loopback, and
		// the OUTPUT entry below matches every LOCAL destination -- loopback
		// included. Without this exclusion the service's own
		// 127.0.0.1:<internal port> dials are DNATed to the docker network ip,
		// where a host-networked service has no listener: the dial fails
		// "connection refused" while `ss` still shows the child LISTENing on
		// loopback. That is the mechanism behind the "bind paradox" (SIGNALS
		// 11.3) -- binding a child to 0.0.0.0 only ever appeared to fix it
		// because a wildcard listener also accepts on the DNAT destination ip.
		//
		// Excluding the destination on the ENTRY rule, rather than returning
		// inside the block chain, keeps this independent of rule order:
		// `redirect` inserts its DNAT rules at the head of the chain on every
		// deploy, so anything placed inside the chain sinks below them.
		//
		// Only host-networked services are excluded. A service in a docker
		// network is legitimately reached through this DNAT, and for it the
		// docker network ip is where the container actually listens.
		loopbackSubnet := "127.0.0.0/8"
		if networkConfig.ipv6 {
			loopbackSubnet = "::1/128"
		}
		chainCmd := func(op string, entryChainName string) *exec.Cmd {
			args := []string{"-t", "nat", op, entryChainName, "-m", "addrtype", "--dst-type", "LOCAL"}
			if self.hostNetworking && entryChainName == "OUTPUT" {
				args = append(args, "!", "-d", loopbackSubnet)
			}
			args = append(args, "-j", chainName)
			return sudo2(networkConfig.iptablesCommand, args...)
		}

		// apply chain to external traffic to local
		// do not add if already exists
		if err := runAndLog(chainCmd("-C", "PREROUTING")); err != nil {
			if err := runAndLog(chainCmd("-I", "PREROUTING")); err != nil {
				panic(err)
			}
		}

		// apply chain to local traffic to local
		// do not add if already exists
		if err := runAndLog(chainCmd("-C", "OUTPUT")); err != nil {
			if err := runAndLog(chainCmd("-I", "OUTPUT")); err != nil {
				panic(err)
			}
		}

		if self.hostNetworking {
			// drop the pre-exclusion OUTPUT entry a previous warpctl installed.
			// It matches loopback destinations too, so leaving it in place
			// would keep DNATing the dials the rule above is meant to spare,
			// whichever of the two the packet reaches first. Guarded by -C so a
			// converged host does nothing.
			legacyOutputCmd := func(op string) *exec.Cmd {
				return sudo2(
					networkConfig.iptablesCommand, "-t", "nat", op, "OUTPUT",
					"-m", "addrtype", "--dst-type", "LOCAL",
					"-j", chainName,
				)
			}
			for runAndLog(legacyOutputCmd("-C")) == nil {
				if err := runAndLog(legacyOutputCmd("-D")); err != nil {
					break
				}
			}
		}
	}
}

// Tracks whether a started container is still a disposable candidate. Once
// redirect commits public traffic to it, later housekeeping failures must not
// stop it and leave the DNAT chain pointing at a dead socket.
type deploymentCutover struct {
	containerId string
	committed   bool
	kill        func(string) error
}

// Uses synchronous cleanup because the control process may exit immediately
// after an uncommitted deployment error.
func newDeploymentCutover(containerId string) *deploymentCutover {
	return &deploymentCutover{
		containerId: containerId,
		kill: func(containerId string) error {
			return NewKillWorker(containerId).Run()
		},
	}
}

// Protects the candidate once a validated redirect is allowed to mutate live
// rules. Redirect is insert-first but not transactional across every family,
// so rollback from that point can itself create a dead DNAT target.
func (self *deploymentCutover) commit() {
	self.committed = true
}

// Undoes commit when the redirect it allowed was refused before it changed any
// rule, so that no rule can target the candidate, which rollbackIfUncommitted
// then stops.
func (self *deploymentCutover) revoke() {
	self.committed = false
}

// Stops only a candidate that never became a public traffic target.
func (self *deploymentCutover) rollbackIfUncommitted() error {
	if !self.committed && self.containerId != "" {
		return self.kill(self.containerId)
	}
	return nil
}

// Reports post-cutover failure without rolling back the healthy public target.
// Run retains the committed generation and retries its owned retirement.
func completeDeploymentCutover(cutover *deploymentCutover, housekeeping func() error) error {
	if !cutover.committed {
		panic("deployment cutover was not committed")
	}
	if err := housekeeping(); err != nil {
		Err.Printf("Deployment cutover committed; housekeeping deferred: %s\n", err)
		return err
	}
	return nil
}

// Serializes candidate startup through ready promotion and settling. Old
// retirement stays synchronous for this block, without holding sibling groups
// behind its full graceful drain timeout.
func (self *RunWorker) deploy() error {
	if self.pendingDeployment != nil {
		return self.completePendingDeployment(false)
	}
	if !self.staggerHostDrain {
		return self.deployContainerOverlap(false, nil)
	}

	lock := newHostDrainLock(
		self.warpState.warpSettings.RequireWarpHome(),
		self.env,
		self.service,
	)
	return lock.runRollout(hostDrainLockTimeout, func(release func()) error {
		err := self.deployContainerOverlap(true, func() {
			// Keep the next block out until redirects and conntrack have settled.
			select {
			case <-self.quitEvent.Ctx.Done():
			case <-time.After(hostDrainSettleTimeout):
			}
			release()
		})
		// A failed, unpromoted candidate still consumes the one warmup slot.
		// Retain this service's existing lease while its bounded cleanup
		// attempts retry. A promoted candidate already released above, and
		// unrelated services use different lease files.
		for self.pendingCandidateCleanup != "" {
			if self.quitEvent.WaitForSet(WarpPollTimeout) {
				// The exiting worker cannot keep a process-owned flock. Startup
				// reconciliation inherits remaining same-block Docker state.
				return err
			}
			if cleanupErr := self.retirements.run(self.quitEvent.Ctx, self.pendingCandidateCleanup, KillTimeout); cleanupErr != nil {
				Err.Printf("Failed candidate cleanup retains host rollout lease: %s\n", cleanupErr)
				continue
			}
			self.pendingCandidateCleanup = ""
		}
		// Keep the original readiness/cutover and cleanup failure visible
		// even when a later cleanup attempt succeeds.
		return err
	})
}

// Starts and cuts over one container. A staggered worker releases its host
// lease through promoted only after ready cutover, then joins the old drain
// before this block can deploy again. Failed candidates join cleanup first.
func (self *RunWorker) deployContainerOverlap(joinOldDrain bool, promoted func()) (returnErr error) {
	// A routing-only lb unit runs no lb: a transparent interface has none, and
	// an lb_alt interface's public ports belong to connect's split, so its unit
	// never starts nginx or publishes nginx's public port map
	// (publicPortServiceTargets) there. Run never deploys one; this holds it.
	if self.isRoutingOnlyLb() {
		return errors.New("a routing-only lb unit deploys no container")
	}
	externalPortsToInternalPort, servicePortsToInternalPort := self.assignDeployPorts()
	if externalPortsToInternalPort == nil {
		if self.quitEvent.IsSet() {
			return errors.New("could not allocate ports (quit)")
		}
		if self.hostNetworking && self.bindsLbAltInterfaces() && self.orphanDrain == nil {
			if err := self.reconcileOrphanedServiceBlockContainers(false); err != nil {
				return fmt.Errorf("reconcile occupied lb_alt pool: %w", err)
			}
		}
		// Do not wait here while holding the version/config target captured by
		// Run. Returning to the watcher makes every retry poll the desired
		// versions again; otherwise a deployment blocked by a full pool can wake
		// hours later and activate an obsolete image.
		return errors.New("could not allocate ports (pool occupied)")
	}
	Err.Printf(
		"Ports %s, %s\n",
		mapStr(externalPortsToInternalPort),
		mapStr(servicePortsToInternalPort),
	)

	deployedContainerId, err := self.startContainer(servicePortsToInternalPort)
	cutover := newDeploymentCutover(deployedContainerId)
	cutover.kill = func(containerId string) error {
		// A failed candidate must still get cleanup when readiness itself
		// observed quit. Retry ownership survives a failed Docker command.
		err := self.retirements.run(context.Background(), containerId, KillTimeout)
		if err != nil {
			self.pendingCandidateCleanup = containerId
		}
		return err
	}
	defer func() {
		if err := cutover.rollbackIfUncommitted(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("failed candidate cleanup: %w", err))
		}
	}()
	if err != nil {
		Err.Printf("Start container failed: %s\n", err)
		return err
	}

	if err := self.pollContainerStatus(servicePortsToInternalPort, NewContainerPollTimeout); err != nil {
		return err
	}
	if err := self.pollConnectTransportReadiness(NewContainerPollTimeout); err != nil {
		return err
	}
	// a connect block on an lb_alt host: the candidate generation itself must
	// report ready, with its route file and every public socket (lbalt_worker.go)
	if err := self.pollLbAltWorkerCandidate(servicePortsToInternalPort); err != nil {
		return err
	}

	// Reject known ownership conflicts before entering the non-transactional
	// redirect. Once insertion starts, retaining the healthy candidate is safer
	// than stopping a process that any already-inserted rule can target.
	if err := self.validateRedirectPortOwnership(externalPortsToInternalPort); err != nil {
		return err
	}
	cutover.commit()
	// on an lb_alt host the block's chains belong to the committed candidate
	// from now on (lbalt_worker.go)
	self.assignLbAltWorkerChains(servicePortsToInternalPort)
	// A connect block on an lb_alt host moves its lb_alt chains to the ready
	// candidate before the pool cutover, and an lb back on nginx removes its
	// interface's lb_alt split once its public DNAT is in place
	// (lbalt_worker.go).
	promote := func() error {
		if err := self.writeLbAltWorkerBlockChains(servicePortsToInternalPort); err != nil {
			return err
		}
		if err := self.redirect(externalPortsToInternalPort, servicePortsToInternalPort, deployedContainerId); err != nil {
			return err
		}
		self.removeLbAltWorkerSplitAfterCutover()
		return nil
	}

	housekeeping := func() error {
		if self.hostNetworking {
			runningContainers, err := self.findServiceBlockContainers(true)
			if err != nil {
				return fmt.Errorf("discover overlapping host-network containers: %w", err)
			}

			Err.Printf("Found overlapping containers (%s) %s\n", deployedContainerId, strings.Join(runningContainers, ", "))
			overlappingContainerIds := []string{}
			for _, containerId := range runningContainers {
				if !containerIdsEqual(containerId, deployedContainerId) {
					overlappingContainerIds = append(overlappingContainerIds, containerId)
				}
			}
			var beforeStop func() error
			if self.bindsLbAltInterfaces() {
				beforeStop = func() error {
					return self.recheckLbAltPromotion(deployedContainerId, servicePortsToInternalPort)
				}
			}
			return self.drainContainersWithCheck(overlappingContainerIds, beforeStop)
		}

		runningContainers, err := self.findRunningContainers()
		if err != nil {
			return fmt.Errorf("discover overlapping bridged containers: %w", err)
		}

		// Verify the internal ports before scheduling old owners for drain.
		for _, internalPort := range servicePortsToInternalPort {
			if containerId, ok := runningContainers[internalPort]; !ok || !containerIdsEqual(deployedContainerId, containerId) {
				return fmt.Errorf("container is not listening on internal port %d", internalPort)
			}
		}

		containerIds := map[string]bool{}
		for _, internalPorts := range self.portBlocks.externalsToInternals {
			for _, internalPort := range internalPorts {
				if containerId, ok := runningContainers[internalPort]; ok {
					containerIds[containerId] = true
				}
			}
		}
		Err.Printf("Found overlapping containers (%s) %s\n", deployedContainerId, strings.Join(maps.Keys(containerIds), ", "))
		overlappingContainerIds := []string{}
		for containerId := range containerIds {
			if !containerIdsEqual(containerId, deployedContainerId) {
				overlappingContainerIds = append(overlappingContainerIds, containerId)
			}
		}
		return self.drainContainers(overlappingContainerIds)
	}

	if err := promote(); err != nil {
		if !self.bindsLbAltInterfaces() {
			// The block wrote no lb_alt chain, and redirect fails only by
			// refusing before it changes a rule, so no rule points at the
			// candidate: it is stopped as one that never took traffic, and
			// the next poll deploys afresh, rather than it running on with
			// no owner beside the next candidate.
			cutover.revoke()
			return err
		}
		// Some lb_alt chain may already point at the committed candidate, so
		// it stays the deployed generation: the poll loop finishes its
		// promotion instead of starting another candidate on every retry. The
		// host rollout lease is released once this returns.
		needsPromotion := true
		self.pendingDeployment = self.newDeploymentRetirement(deployedContainerId, servicePortsToInternalPort, func() error {
			if needsPromotion {
				if err := self.recheckLbAltPromotion(deployedContainerId, servicePortsToInternalPort); err != nil {
					return err
				}
				if err := self.checkLbAltDeploymentTarget(); err != nil {
					return err
				}
				if err := promote(); err != nil {
					return err
				}
				needsPromotion = false
				self.cleanupStaleConntrack()
			}
			return completeDeploymentCutover(cutover, housekeeping)
		})
		return &deploymentRetirementError{err: fmt.Errorf("lb_alt promotion incomplete: %w", err)}
	}

	// Once promotion settles, siblings may proceed independently of retirement.
	self.cleanupStaleConntrack()
	if promoted != nil {
		promoted()
	}

	self.pendingDeployment = self.newDeploymentRetirement(deployedContainerId, servicePortsToInternalPort, func() error {
		return completeDeploymentCutover(cutover, housekeeping)
	})
	return self.completePendingDeployment(joinOldDrain)
}

// Retires old containers with their full grace, outside the candidate lease.
// Startup reconciliation also comes here after preserving live DNAT owners;
// it starts no replacement and must not monopolize the host's warmup lease.
func (self *RunWorker) drainContainers(containerIds []string) error {
	return self.drainContainersWithCheck(containerIds, nil)
}

// A predecessor's stop can take the full grace. Check the candidate again
// before each subsequent stop, including a previously failed retirement.
func (self *RunWorker) drainContainersWithCheck(containerIds []string, beforeStop func() error) error {
	// Retain failed exact IDs even if discovery no longer sees them running.
	for _, pendingId := range self.retirements.pendingIds() {
		if !slices.ContainsFunc(containerIds, func(id string) bool { return containerIdsEqual(id, pendingId) }) {
			containerIds = append(containerIds, pendingId)
		}
	}
	if len(containerIds) == 0 {
		return nil
	}

	Err.Printf("Draining %d overlapping container(s)\n", len(containerIds))
	var retirementErrors []error
	for _, containerId := range containerIds {
		if beforeStop != nil {
			if err := beforeStop(); err != nil {
				retirementErrors = append(retirementErrors, err)
				break
			}
		}
		if err := self.retirements.run(self.retirementContext(), containerId, DrainTimeout); err != nil {
			retirementErrors = append(retirementErrors, err)
			continue
		}
		// the drained container's sockets are now closed; unpin any flows
		// still steered to its ports so their next packet re-resolves against
		// the current DNAT rules
		self.cleanupStaleConntrack()
	}
	return errors.Join(retirementErrors...)
}

// The internal port the next candidate takes for each external port of the
// block, the first in pool order that is free, and the same by service port;
// nil when some external port has none, which the watcher retries. A port is
// not free while a socket holds it (findOccupiedPortsAndSockets), or while a
// chain of the block still DNATs to it: its own chain, and on a connect block
// of an lb_alt host its lb_alt chains. A committed generation that died
// leaves the chains pointing at its ports, though no socket holds them, and a
// candidate given one would take public traffic as soon as it binds, before
// its readiness poll and cutover. The ports are free again once a cutover
// moves the chains off them.
func (self *RunWorker) assignDeployPorts() (map[int]int, map[int]int) {
	if self.quitEvent.IsSet() {
		return nil, nil
	}

	externalPortsToInternalPort := map[int]int{}
	occupiedPorts, err := self.findOccupiedPorts()
	if err != nil {
		panic(err)
	}
	for internalPort := range occupiedPorts {
		Err.Printf("Found occupied port: %d\n", internalPort)
	}
	// Without host networking, occupancy is docker's published ports, and the
	// chain holds REDIRECT rules, which poolChainTargetPorts does not read.
	if self.hostNetworking {
		configuredInternalPorts, err := self.configuredInternalPorts()
		if err != nil {
			panic(err)
		}
		poolChainPorts, err := self.poolChainTargetPorts(configuredInternalPorts)
		if err != nil {
			panic(err)
		}
		for internalPort := range poolChainPorts {
			if !occupiedPorts[internalPort] {
				Err.Printf("Found pool chain target port: %d\n", internalPort)
				occupiedPorts[internalPort] = true
			}
		}
	}
	// A connect block on an lb_alt host never hands a candidate a port its
	// lb_alt chains still DNAT to, though no socket holds it (lbalt_worker.go).
	lbAltChainPorts, err := self.lbAltWorkerChainPorts()
	if err != nil {
		panic(err)
	}
	for internalPort := range lbAltChainPorts {
		if !occupiedPorts[internalPort] {
			Err.Printf("Found lb_alt chain target port: %d\n", internalPort)
			occupiedPorts[internalPort] = true
		}
	}
	for externalPort, internalPorts := range self.portBlocks.externalsToInternals {
		for _, internalPort := range internalPorts {
			if !occupiedPorts[internalPort] {
				externalPortsToInternalPort[externalPort] = internalPort
				break
			}
		}
	}

	// A retry belongs to the outer watcher, not this allocation routine. The
	// watcher repolls the deployment target before trying again.
	if len(externalPortsToInternalPort) < len(self.portBlocks.externalsToInternals) {
		return nil, nil
	}

	servicePortsToInternalPort := map[int]int{}
	for externalPort, servicePort := range self.portBlocks.externalsToService {
		internalPort := externalPortsToInternalPort[externalPort]
		servicePortsToInternalPort[servicePort] = internalPort
	}

	return externalPortsToInternalPort, servicePortsToInternalPort
}

// The block's occupied pool ports (findOccupiedPortsAndSockets).
func (self *RunWorker) findOccupiedPorts() (map[int]bool, error) {
	occupiedPorts, _, err := self.findOccupiedPortsAndSockets()
	return occupiedPorts, err
}

// The block's occupied pool ports, and with host networking the socket
// snapshot they were read from (nil otherwise).
//
// With host networking a pool port is occupied when any socket, tcp or udp,
// listens on it on any address (lbalt_ports.go). The pool belongs to this block
// alone, so any listener inside it is this block's however it is bound:
//   - on the services bridge or the block's docker network;
//   - on an lb_alt interface bridge, where a connect generation binds its
//     public sockets with SO_REUSEPORT, so a bind there succeeds on a port a
//     draining generation still holds;
//   - on loopback, where the grafana bundle keeps loki, mimir and grafana
//     behind its authenticated front. A scan anchored only on the docker
//     network ip handed those ports to the next deploy, whose children then
//     died "bind: address already in use" on a loop;
//   - on a wildcard.
//
// ss lists every address in full, as does netstat's wide listing where ss
// cannot run. netstat -tuln cut long IPv6 addresses to fit its column, so the
// bridge IPv6 rows never matched:
//
//	tcp   LISTEN 0      4096       192.0.2.1:7201        0.0.0.0:*
//	udp   UNCONN 0      0       198.51.100.1:7231        0.0.0.0:*
//	tcp   LISTEN 0      4096   [2001:db8:1::1]:7231         [::]:*
//	tcp   LISTEN 0      4096       127.0.0.1:7261        0.0.0.0:*
func (self *RunWorker) findOccupiedPortsAndSockets() (map[int]bool, *listenSockets, error) {
	occupiedPorts := map[int]bool{}
	if !self.hostNetworking {
		runningContainers, err := self.findRunningContainers()
		if err != nil {
			return nil, nil, err
		}
		for internalPort := range runningContainers {
			occupiedPorts[internalPort] = true
		}
		return occupiedPorts, nil, nil
	}

	started := time.Now()
	// the listing, tens of thousands of udp sockets on a busy edge, is parsed
	// without being copied into the journal
	sockets, err := readListenSockets(func(name string, args []string) (commandOutput, error) {
		return runQuiet(exec.Command(name, args...))
	})
	if err != nil {
		return nil, nil, err
	}
	for _, internalPorts := range self.portBlocks.externalsToInternals {
		for _, internalPort := range internalPorts {
			if sockets.holdsPort(internalPort) {
				occupiedPorts[internalPort] = true
			}
		}
	}
	Err.Printf(
		"Socket discovery service=%s block=%s scanned=%d occupied_pool_ports=%d duration=%s\n",
		self.service,
		self.block,
		sockets.rowCount,
		len(occupiedPorts),
		time.Since(started).Round(time.Millisecond),
	)
	return occupiedPorts, sockets, nil
}

// cleanupStaleConntrack deletes udp conntrack entries that pin client flows to
// internal ports in this block's pool that no longer have a listener.
//
// The DNAT decision for a flow is made once, when its conntrack entry is
// created; later packets are translated via the entry, not the current rules.
// That is what lets in-flight flows keep reaching the draining container after
// a deploy repoints the DNAT rules at the new internal port. But a udp client
// that never stops transmitting - e.g. a wireguard client with 25s persistent
// keepalives and 5s handshake retries - refreshes its entry faster than the
// conntrack udp timeout, so the entry outlives the drained container. From then
// on every packet is translated to a port nothing listens on and is dropped,
// while the client's own retries keep the dead entry alive: the tunnel can
// never recover until the client changes source port (i.e. the user restarts
// it). Deleting the stale entries breaks that cycle - the flow's next packet
// re-evaluates the DNAT rules, reaches the live container, and the client's
// normal re-handshake restores the tunnel.
//
// Deleting an entry whose target port has no listener on any address is safe
// at any moment: such a flow is blackholed anyway, and the generation that
// held the port is retired. A connect block's public flows are translated to
// its lb_alt interface bridges as well as its own network, so those bridges
// are cleaned too (lbalt_ports.go).
func (self *RunWorker) cleanupStaleConntrack() {
	if !self.hostNetworking || self.portBlocks == nil {
		return
	}
	occupiedPorts, sockets, err := self.findOccupiedPortsAndSockets()
	if err != nil {
		Err.Printf("Conntrack cleanup skipped (could not find occupied ports): %s\n", err)
		return
	}
	self.cleanupStaleConntrackForOccupiedPorts(occupiedPorts)
	self.cleanupStaleLbAltBridgeConntrack(occupiedPorts, sockets)
}

// One bridge and family's cleanup, for its summary line.
type conntrackCleanupStats struct {
	family string
	// the bridge address of an lb_alt bridge cleanup; empty for the block's
	// own network
	bridge         string
	scanned        int
	candidatePorts int
	stalePorts     int
	deletedFlows   int
	errors         []string
	duration       time.Duration
}

func conntrackCommandForEuid(euid int, args ...string) *exec.Cmd {
	if euid == 0 {
		return exec.Command("conntrack", args...)
	}
	return sudo("conntrack", args...)
}

func conntrackCommand(args ...string) *exec.Cmd {
	return conntrackCommandForEuid(os.Geteuid(), args...)
}

func quietCommandError(err error) string {
	// Do not return captured stdout/stderr: netstat and conntrack output can be
	// enormous and may contain unrelated host socket/flow details. The command's
	// exit error is sufficient for the aggregate failure signal.
	return err.Error()
}

func conntrackZeroResult(output commandOutput, operation string) bool {
	detail := string(output.stderr)
	return strings.Contains(detail, "0 flow entries have been "+operation)
}

// parseConntrackSaveReplyPorts parses conntrack's round-trippable `-o save`
// format. Each output line is one flow and contains the reply source port as a
// separate flag/value pair.
func parseConntrackSaveReplyPorts(out []byte) (map[int]int, int, error) {
	entryCountsByPort := map[int]int{}
	scanned := 0
	for lineNumber, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		scanned++
		replyPort := 0
		for i, field := range fields {
			if field != "--reply-port-src" || len(fields) <= i+1 {
				continue
			}
			port, err := strconv.Atoi(fields[i+1])
			if err != nil || port < 1 || 65535 < port {
				return nil, 0, fmt.Errorf(
					"invalid reply source port on conntrack output line %d",
					lineNumber+1,
				)
			}
			replyPort = port
			break
		}
		if replyPort == 0 {
			return nil, 0, fmt.Errorf(
				"missing reply source port on conntrack output line %d",
				lineNumber+1,
			)
		}
		entryCountsByPort[replyPort]++
	}
	return entryCountsByPort, scanned, nil
}

// Cleans the block's own network, in each family it has, of the tuples on pool
// ports that are not occupied.
func (self *RunWorker) cleanupStaleConntrackForOccupiedPorts(occupiedPorts map[int]bool) []conntrackCleanupStats {
	candidatePorts := self.staleConntrackCandidatePorts(occupiedPorts)

	allStats := []conntrackCleanupStats{}
	for _, networkConfig := range self.getNetworkConfigs() {
		family := "ipv4"
		if networkConfig.ipv6 {
			family = "ipv6"
		}
		// The docker network ip is the DNAT destination (see redirect), so a
		// filtered dump returns only flows translated through this interface.
		stats := cleanupStaleConntrackOnBridge(family, networkConfig.dockerNetwork.interfaceIp, candidatePorts)
		self.logConntrackCleanup(stats)
		allStats = append(allStats, stats)
	}
	return allStats
}

// Deletes the udp tuples whose reply source is the bridge address and one of
// the candidate ports. A filtered list comes first, so an empty pool costs one
// read, and only ports with tuples get a delete.
func cleanupStaleConntrackOnBridge(family string, bridgeIp string, candidatePorts map[int]bool) conntrackCleanupStats {
	started := time.Now()
	stats := conntrackCleanupStats{
		family:         family,
		candidatePorts: len(candidatePorts),
	}
	listResult, listErr := runQuiet(conntrackCommand(
		"-L",
		"-f", family,
		"-p", "udp",
		"--reply-src", bridgeIp,
		"-o", "save",
	))
	if listErr != nil && !conntrackZeroResult(listResult, "shown") {
		stats.errors = append(stats.errors, "list: "+quietCommandError(listErr))
	} else {
		entryCountsByPort, scanned, parseErr := parseConntrackSaveReplyPorts(listResult.stdout)
		stats.scanned = scanned
		if parseErr != nil {
			stats.errors = append(stats.errors, "list parse: "+parseErr.Error())
		} else {
			stalePorts := []int{}
			for replyPort := range entryCountsByPort {
				if candidatePorts[replyPort] {
					stalePorts = append(stalePorts, replyPort)
				}
			}
			slices.Sort(stalePorts)
			stats.stalePorts = len(stalePorts)

			for _, stalePort := range stalePorts {
				deleteResult, deleteErr := runQuiet(conntrackCommand(
					"-D",
					"-f", family,
					"-p", "udp",
					"--reply-src", bridgeIp,
					"--reply-port-src", strconv.Itoa(stalePort),
					"-o", "save",
				))
				if deleteErr != nil {
					// A flow can expire between the list and delete operations.
					// conntrack reports that benign race as a nonzero exit.
					if !conntrackZeroResult(deleteResult, "deleted") {
						stats.errors = append(
							stats.errors,
							fmt.Sprintf(
								"delete port %d: %s",
								stalePort,
								quietCommandError(deleteErr),
							),
						)
					}
					continue
				}
				_, deletedFlows, parseErr := parseConntrackSaveReplyPorts(deleteResult.stdout)
				if parseErr != nil {
					stats.errors = append(
						stats.errors,
						fmt.Sprintf("delete port %d parse: %s", stalePort, parseErr),
					)
					continue
				}
				stats.deletedFlows += deletedFlows
			}
		}
	}
	stats.duration = time.Since(started)
	return stats
}

// One summary line per bridge and family. Flow rows are never logged; an lb_alt
// bridge line names its bridge address, which is a host bridge, not a client.
func (self *RunWorker) logConntrackCleanup(stats conntrackCleanupStats) {
	bridgeField := ""
	if stats.bridge != "" {
		bridgeField = " bridge=" + stats.bridge
	}
	Err.Printf(
		"Conntrack cleanup service=%s block=%s family=%s%s scanned=%d candidate_ports=%d stale_ports=%d deleted_flows=%d errors=%d duration=%s%s\n",
		self.service,
		self.block,
		stats.family,
		bridgeField,
		stats.scanned,
		stats.candidatePorts,
		stats.stalePorts,
		stats.deletedFlows,
		len(stats.errors),
		stats.duration.Round(time.Millisecond),
		summarizeConntrackErrors(stats.errors),
	)
}

func summarizeConntrackErrors(errors []string) string {
	if len(errors) == 0 {
		return ""
	}
	detail := strings.Join(errors, "; ")
	const maxDetailBytes = 1024
	if maxDetailBytes < len(detail) {
		detail = detail[:maxDetailBytes] + "..."
	}
	return fmt.Sprintf(" error_details=%q", detail)
}

func (self *RunWorker) startContainer(servicePortsToInternalPort map[int]int) (string, error) {
	// Run selected these versions before it could wait for the service lease.
	// Check again at the start boundary, before pulling or allocating anything.
	if err := self.verifyDeploymentTarget(); err != nil {
		return "", err
	}
	vaultMount := "/srv/warp/vault"
	configMount := "/srv/warp/config"
	siteMount := "/srv/warp/site"
	dataMount := "/srv/warp/data"
	runMount := "/srv/warp/run"

	containerName := fmt.Sprintf(
		"%s-%s-%s-%s-%d",
		self.env,
		self.service,
		self.block,
		convertVersionToDocker(self.deployedVersion.String()),
		time.Now().UnixMilli(),
	)
	imageName := fmt.Sprintf(
		"%s/%s-%s:%s",
		self.warpState.warpSettings.RequireDockerNamespace(),
		self.env,
		self.service,
		convertVersionToDocker(self.deployedVersion.String()),
	)

	if err := self.pullImage(imageName); err != nil {
		return "", err
	}
	imageDigest, err := inspectPulledImageDigest(imageName)
	if err != nil {
		return "", err
	}
	// on an lb_alt host, the generation's route file (lbalt_worker.go)
	lbAltArgs, lbAltEnv, err := self.prepareLbAltWorkerGeneration(containerName, servicePortsToInternalPort)
	if err != nil {
		return "", err
	}
	// for an edge service, a slot none of the service's running processes on this host holds, the other block's
	// and the one this deploy replaces among them, taken under the service's slot lock, which is held until docker
	// run answers below; any other service's slot is 0 (run_deploy_slot.go)
	deploySlot, releaseDeploySlot, err := self.takeDeploySlot()
	if err != nil {
		return "", err
	}
	defer releaseDeploySlot()

	args := []string{
		"--label", fmt.Sprintf("%s-%s-%s", self.env, self.service, self.block),
		"--label", fmt.Sprintf("version=%s", convertVersionToDocker(self.deployedVersion.String())),
		// retain labels for container inventory; journald stream identity is set below. The slot listing filters
		// on the env and service labels
		"--label", fmt.Sprintf("%s=%s", warpEnvLabel, self.env),
		"--label", fmt.Sprintf("%s=%s", warpServiceLabel, self.service),
		"--label", fmt.Sprintf("warp.block=%s", self.block),
		// the next deploy reads the slot back from it
		"--label", fmt.Sprintf("%s=%d", deploySlotLabel, deploySlot),
		"--label", fmt.Sprintf("warp.image_digest=%s", imageDigest),
		"--name", containerName,
		"-d",
		// see https://docs.docker.com/engine/containers/start-containers-automatically/
		// "--restart=unless-stopped",
		// see https://oneuptime.com/blog/post/2026-02-08-how-to-optimize-docker-for-high-throughput-applications
		"--cpu-period=0",
	}
	isolationArgs, err := containerIsolationArgs(self.service, self.capNetAdmin, self.containerUser, self.dockerMountMode)
	if err != nil {
		return "", err
	}
	args = append(args, isolationArgs...)

	args = append(args, []string{"--ulimit", fmt.Sprintf("nofile=%d:%d", 1024*1024, 1024*1024)}...)

	if self.hostNetworking {
		args = append(args, []string{"--network", "host"}...)
	} else {
		// publish the ports in order so that changed can be easily diffed
		orderedServicePorts := maps.Keys(servicePortsToInternalPort)
		slices.Sort(orderedServicePorts)
		for _, servicePort := range orderedServicePorts {
			internalPort := servicePortsToInternalPort[servicePort]
			// docker by default accepts connections on both IPv4 and IPv6
			// publish both tcp and udp
			args = append(args, []string{"-p", fmt.Sprintf("%d:%d/tcp", internalPort, servicePort)}...)
			args = append(args, []string{"-p", fmt.Sprintf("%d:%d/udp", internalPort, servicePort)}...)
		}
		if self.dockerNetwork != nil {
			args = append(args, []string{"--network", self.dockerNetwork.networkName}...)
		} else {
			args = append(args, []string{"--network", self.servicesDockerNetwork.networkName}...)
		}
	}
	// docker services run on ipv4 only
	if self.dockerNetwork != nil {
		args = append(args, []string{"--add-host", fmt.Sprintf("%s:%s", self.dockerNetwork.networkName, self.dockerNetwork.ipv4.interfaceIp)}...)
	}
	args = append(args, []string{"--add-host", fmt.Sprintf("%s:%s", self.servicesDockerNetwork.networkName, self.servicesDockerNetwork.ipv4.interfaceIp)}...)

	switch self.vaultMountMode {
	case MOUNT_MODE_YES:
		args = append(args, []string{
			"--mount",
			fmt.Sprintf(
				"type=bind,source=%s,target=%s,readonly",
				self.warpState.warpSettings.RequireVaultHome(),
				vaultMount,
			),
		}...)
	}

	switch self.configMountMode {
	case MOUNT_MODE_YES:
		configVersionHome := filepath.Join(
			self.warpState.warpSettings.RequireConfigHome(),
			self.deployedConfigVersion.String(),
		)
		args = append(args, []string{
			"--mount",
			fmt.Sprintf(
				"type=bind,source=%s,target=%s,readonly",
				configVersionHome,
				configMount,
			),
		}...)
	case MOUNT_MODE_ROOT:
		// mount as read-write (default)
		args = append(args, []string{
			"--mount",
			fmt.Sprintf(
				"type=bind,source=%s,target=%s",
				self.warpState.warpSettings.RequireConfigHome(),
				configMount,
			),
		}...)
	}

	switchesMountArgs := self.switchesMountArgs()
	args = append(args, switchesMountArgs...)

	switch self.siteMountMode {
	case MOUNT_MODE_YES:
		args = append(args, []string{
			"--mount",
			fmt.Sprintf(
				"type=bind,source=%s,target=%s,readonly",
				self.warpState.warpSettings.RequireSiteHome(),
				siteMount,
			),
		}...)
	}

	secretMountArgs, err := serviceSecretMountArgs(self.warpState.warpSettings, self.env, self.service, self.secretFiles)
	if err != nil {
		return "", err
	}
	args = append(args, secretMountArgs...)
	args = append(args, lbAltArgs...)

	runMountArgs, err := runMountArgs(self.warpState.warpSettings, self.service, self.runMountMode, runMount)
	if err != nil {
		return "", err
	}
	args = append(args, runMountArgs...)

	switch self.dataMountMode {
	case MOUNT_MODE_YES:
		// a persistent docker volume that survives redeploys,
		// shared by all blocks of the service on this host
		args = append(args, []string{
			"--mount",
			fmt.Sprintf(
				"type=volume,source=warp-%s-%s-data,target=%s",
				self.env,
				self.service,
				dataMount,
			),
		}...)
	}

	env := map[string]string{
		"WARP_VERSION":      self.deployedVersion.String(),
		"WARP_ENV":          self.env,
		"WARP_SERVICE":      self.service,
		"WARP_DOMAIN":       self.domain,
		"WARP_BLOCK":        self.block,
		"WARP_SLOT":         strconv.Itoa(deploySlot),
		"WARP_IMAGE_DIGEST": imageDigest,
	}
	if host, err := os.Hostname(); err == nil {
		env["WARP_HOST"] = host
	}
	if 0 < self.memoryLimit {
		// use 90% as a soft limit
		softMemoryLimit := (self.memoryLimit * 9) / 10
		env["GOMEMLIMIT"] = fmt.Sprintf("%dB", softMemoryLimit)
	}
	if 0 < self.coreLimit {
		env["GOMAXPROCS"] = fmt.Sprintf("%d", self.coreLimit)
	}
	if self.limitExcludeSubnets != "" {
		env["WARP_LIMIT_EXCLUDE_SUBNETS"] = self.limitExcludeSubnets
	}

	// service_port:internal_port
	portParts := []string{}
	for servicePort, internalPort := range servicePortsToInternalPort {
		portParts = append(portParts, fmt.Sprintf("%d:%d", servicePort, internalPort))
	}
	env["WARP_PORTS"] = strings.Join(portParts, ",")
	if self.hostNetworking {
		var ipv4 string
		var ipv6 string

		if self.dockerNetwork != nil {
			if self.dockerNetwork.ipv4 != nil {
				ipv4 = self.dockerNetwork.ipv4.interfaceIp
			}
			if self.dockerNetwork.ipv6 != nil {
				ipv6 = self.dockerNetwork.ipv6.interfaceIp
			}
		} else {
			if self.servicesDockerNetwork.ipv4 != nil {
				ipv4 = self.servicesDockerNetwork.ipv4.interfaceIp
			}
			if self.servicesDockerNetwork.ipv6 != nil {
				ipv6 = self.servicesDockerNetwork.ipv6.interfaceIp
			}
		}

		env["WARP_HOST_IPV4"] = ipv4
		env["WARP_HOST_IPV6"] = ipv6

		if 0 < self.fwMark {
			env["WARP_FWMARK"] = strconv.Itoa(self.fwMark)
		}
	}

	if self.deployedConfigVersion != nil {
		env["WARP_CONFIG_VERSION"] = self.deployedConfigVersion.String()
	}
	if self.vaultMountMode != MOUNT_MODE_NO {
		env["WARP_VAULT"] = vaultMount
	}
	if self.configMountMode != MOUNT_MODE_NO {
		env["WARP_CONFIG"] = configMount
	}
	if 0 < len(switchesMountArgs) {
		env[switches.DirEnv] = switches.MountDir
	}
	if self.siteMountMode != MOUNT_MODE_NO {
		env["WARP_SITE"] = siteMount
	}
	if self.dataMountMode != MOUNT_MODE_NO {
		env["WARP_DATA"] = dataMount
	}
	if self.runMountMode == MOUNT_MODE_YES {
		env["WARP_RUN"] = runMount
	}
	// add the user env vars
	for key, value := range self.envVars {
		env[key] = value
	}
	// the lb_alt route file and generation, which no user env var may replace
	for key, value := range lbAltEnv {
		env[key] = value
	}
	// an env var named like a secret goes by name only (`-e NAME`), its value
	// in the docker client's environment (withSecretEnv), so no argv, sudo log
	// or run log line holds it
	secretEnvValues := map[string]string{}
	for name, value := range env {
		if secretNameRegex.MatchString(name) {
			args = append(args, []string{"-e", name}...)
			secretEnvValues[name] = value
		} else {
			args = append(args, []string{"-e", fmt.Sprintf("%s=%s", name, value)}...)
		}
	}

	// Host-managed Fluent Bit reads the journal without exposing the Docker API
	// to a workload container. The stable tag preserves stream labels.
	args = append(args, containerLogArgs(self.env, self.service, self.block)...)

	// constraint args
	// https://docs.docker.com/engine/containers/resource_constraints/
	if 0 < self.memoryLimit {
		args = append(args, []string{
			"-m", fmt.Sprintf("%db", self.memoryLimit),
			"--oom-kill-disable",
		}...)
	}

	// Execute the inspected id. A concurrent pull may move imageName, but it
	// cannot change the content selected for this container.
	args = append(args, imageDigest)

	args = append(args, self.runArgs...)

	runCmd := withSecretEnv(docker("run", args...), secretEnvValues)

	// Pulling and inspecting the image can take longer than the lease wait.
	// A second bounded read closes that interval before creating a candidate.
	if err := self.verifyDeploymentTarget(); err != nil {
		return "", err
	}
	out, err := outAndLog(runCmd)
	// `docker run` prints the container_id as the only output
	containerId := strings.TrimSpace(string(out))

	if err != nil {
		return containerId, err
	}

	if self.dockerNetwork != nil {
		// allow connect to the services network
		docker("network", "connect", self.servicesDockerNetwork.networkName, containerId)
	}

	return containerId, nil
}

func (self *RunWorker) pollContainerStatus(servicePortsToInternalPort map[int]int, timeout time.Duration) error {
	switch self.statusMode {
	case STATUS_MODE_STANDARD:
		return self.pollBasicContainerStatus(servicePortsToInternalPort, timeout)
	default:
		// wait 30s
		if !self.quitEvent.WaitForSet(30 * time.Second) {
			return nil
		}
		return errors.New("Could not poll status (quit)")
	}
}

func (self *RunWorker) pollBasicContainerStatus(servicePortsToInternalPort map[int]int, timeout time.Duration) error {
	httpPort, ok := servicePortsToInternalPort[80]
	if !ok {
		// no http port - assume ok
		return nil
	}

	// services may need to warm up before exposing a status
	statusTimeout := 60 * time.Second
	dialer := &net.Dialer{
		Timeout: statusTimeout,
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: statusTimeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   statusTimeout,
	}

	poll := func() error {
		var routePrefix string
		if self.statusPrefix == "" {
			routePrefix = ""
		} else {
			routePrefix = fmt.Sprintf("/%s", self.statusPrefix)
		}
		var httpIp string
		if self.hostNetworking {
			if self.dockerNetwork != nil {
				httpIp = self.dockerNetwork.ipv4.interfaceIp
			} else {
				httpIp = self.servicesDockerNetwork.ipv4.interfaceIp
			}
		} else {
			httpIp = "127.0.0.1"
		}
		statusUrl := fmt.Sprintf("http://%s:%d%s/status", httpIp, httpPort, routePrefix)
		Err.Printf("Poll %s\n", statusUrl)

		statusRequest, err := http.NewRequest("GET", statusUrl, nil)
		if err != nil {
			return err
		}
		statusRequest.Host = fmt.Sprintf("%s-%s.%s", self.env, self.service, self.domain)
		statusResponse, err := client.Do(statusRequest)
		if err != nil {
			return err
		}
		defer statusResponse.Body.Close()
		body, err := io.ReadAll(statusResponse.Body)
		Err.Printf("Poll result %s (%s)\n", body, err)
		if err != nil {
			return err
		}
		var warpStatusResponse WarpStatusResponse
		err = json.Unmarshal(body, &warpStatusResponse)
		if err != nil {
			return err
		}
		if warpStatusResponse.IsError() {
			return errors.New(warpStatusResponse.Status)
		}
		return nil
	}

	endTime := time.Now().Add(timeout)
	for !self.quitEvent.IsSet() {
		err := poll()
		if err == nil {
			return nil
		}
		if time.Now().After(endTime) {
			return err
		}
		self.quitEvent.WaitForSet(WarpPollTimeout)
	}
	return errors.New("Could not poll container status (quit)")
}

func pollConnectListenerStatus(
	client *http.Client,
	statusUrl string,
	host string,
	requiredUdpPorts []int,
) error {
	statusRequest, err := http.NewRequest("GET", statusUrl, nil)
	if err != nil {
		return err
	}
	statusRequest.Host = host
	statusResponse, err := client.Do(statusRequest)
	if err != nil {
		return err
	}
	defer statusResponse.Body.Close()
	body, err := io.ReadAll(io.LimitReader(statusResponse.Body, 1<<20))
	if err != nil {
		return err
	}
	if statusResponse.StatusCode < 200 || 300 <= statusResponse.StatusCode {
		return fmt.Errorf("status %d: %s", statusResponse.StatusCode, strings.TrimSpace(string(body)))
	}
	if statusResponse.Header.Get(connectListenersReadyHeader) != "1" {
		return fmt.Errorf("missing %s=1", connectListenersReadyHeader)
	}
	readyUdpPorts := map[int]bool{}
	readyUdpPortsHeader := statusResponse.Header.Get(connectUdpListenersHeader)
	for _, portString := range strings.Split(readyUdpPortsHeader, ",") {
		if portString == "" {
			continue
		}
		port, err := strconv.Atoi(portString)
		if err != nil || port < 1 || 65535 < port {
			return fmt.Errorf("invalid %s=%q", connectUdpListenersHeader, readyUdpPortsHeader)
		}
		readyUdpPorts[port] = true
	}
	for _, port := range requiredUdpPorts {
		if !readyUdpPorts[port] {
			return fmt.Errorf(
				"%s=%q does not include required UDP/%d",
				connectUdpListenersHeader,
				readyUdpPortsHeader,
				port,
			)
		}
	}
	var warpStatusResponse WarpStatusResponse
	if err := json.Unmarshal(body, &warpStatusResponse); err != nil {
		return err
	}
	if warpStatusResponse.IsError() {
		return errors.New(warpStatusResponse.Status)
	}
	return nil
}

// Before an LB with a UDP forward alias activates, require the explicit
// dynamic listener-ready signal from every Connect block. Direct block ports
// avoid random LB sampling, and the required response header prevents an old
// constant-ok Connect image from authorizing a new transport mapping.
func (self *RunWorker) pollConnectTransportReadiness(timeout time.Duration) error {
	if self.service != "lb" || len(self.forwardPorts["udp"]) == 0 {
		return nil
	}
	if self.servicesDockerNetwork == nil || self.servicesDockerNetwork.ipv4 == nil {
		return errors.New("Connect transport readiness requires the services IPv4 network")
	}

	allPortBlocks := getPortBlocks(self.env)
	connectBlocks := allPortBlocks[""]["connect"]
	if len(connectBlocks) == 0 {
		return errors.New("Connect transport readiness found no Connect blocks")
	}
	blocks := make([]string, 0, len(connectBlocks))
	for block := range connectBlocks {
		blocks = append(blocks, block)
	}
	slices.Sort(blocks)

	type statusTarget struct {
		block            string
		url              string
		requiredUdpPorts []int
	}
	targets := make([]statusTarget, 0, len(blocks))
	for _, block := range blocks {
		portBlock, ok := connectBlocks[block][80]
		if !ok || portBlock.externalPort == 0 {
			return fmt.Errorf("Connect block %s has no HTTP status allocation", block)
		}
		requiredUdpPorts := map[int]bool{}
		// Forward aliases are the exact ports the replacement LB is about
		// to expose. Include them even if the host's checked-out service
		// config is stale relative to its generated unit.
		for _, servicePort := range self.forwardPorts["udp"] {
			requiredUdpPorts[servicePort] = true
		}
		// Also require every current UDP stream allocation for this Connect
		// block, including UDP/443 and any compatibility listener.
		for servicePort, connectPortBlock := range connectBlocks[block] {
			if connectPortBlock.externalPortTypes["udp"] && connectPortBlock.lbTypes["udp"] == "stream" {
				requiredUdpPorts[servicePort] = true
			}
		}
		requiredUdpPortList := maps.Keys(requiredUdpPorts)
		slices.Sort(requiredUdpPortList)
		targets = append(targets, statusTarget{
			block: block,
			url: fmt.Sprintf(
				"http://%s/status",
				net.JoinHostPort(
					self.servicesDockerNetwork.ipv4.interfaceIp,
					strconv.Itoa(portBlock.externalPort),
				),
			),
			requiredUdpPorts: requiredUdpPortList,
		})
	}

	requestTimeout := min(5*time.Second, timeout)
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: requestTimeout}).DialContext,
		},
		Timeout: requestTimeout,
	}
	host := fmt.Sprintf("%s-connect.%s", self.env, self.domain)
	endTime := time.Now().Add(timeout)
	var lastErr error
	for !self.quitEvent.IsSet() {
		allReady := true
		for _, target := range targets {
			Err.Printf("Poll Connect listener readiness %s %s\n", target.block, target.url)
			if err := pollConnectListenerStatus(client, target.url, host, target.requiredUdpPorts); err != nil {
				allReady = false
				lastErr = fmt.Errorf("Connect block %s not listener-ready: %w", target.block, err)
				Err.Printf("%s\n", lastErr)
			}
		}
		if allReady {
			return nil
		}
		if time.Now().After(endTime) {
			return lastErr
		}
		self.quitEvent.WaitForSet(WarpPollTimeout)
	}
	return errors.New("Could not poll Connect transport readiness (quit)")
}

// note "internal port" is also called "host port" in other parts of warp
func (self *RunWorker) validateRedirectPortOwnership(
	externalPortsToInternalPort map[int]int,
) error {
	if !self.hostNetworking {
		return nil
	}
	desiredPorts := map[int]bool{}
	for externalPort, internalPort := range externalPortsToInternalPort {
		desiredPorts[externalPort] = true
		desiredPorts[internalPort] = true
	}
	chainName := self.iptablesChainName()
	chainHeader := regexp.MustCompile(`^Chain\s+(\S+)\s+`)
	dnatPort := regexp.MustCompile(`\b(?:tcp|udp)\s+dpt:(\d+)\b`)
	warpChainPrefix := fmt.Sprintf("WARP-%s-", strings.ToUpper(self.env))

	for _, networkConfig := range self.getNetworkConfigs() {
		out, err := sudo2(
			networkConfig.iptablesCommand,
			"-t", "nat", "-L", "-n",
		).Output()
		if err != nil {
			return fmt.Errorf("inspect %s NAT ownership: %w", networkConfig.iptablesCommand[0], err)
		}
		currentChain := ""
		for _, line := range strings.Split(string(out), "\n") {
			if groups := chainHeader.FindStringSubmatch(line); groups != nil {
				currentChain = groups[1]
				continue
			}
			if currentChain == chainName || !strings.HasPrefix(currentChain, warpChainPrefix) {
				continue
			}
			// The worker's own lb_alt chains (a connect block's block chains,
			// an lb unit's split and block chains) hold its own targets, the
			// public ports of its interfaces; they never claim another
			// block's port.
			if lbAltChainOwnedBy(currentChain, self.env, self.service, self.block) {
				continue
			}
			groups := dnatPort.FindStringSubmatch(line)
			if groups == nil {
				continue
			}
			port, err := strconv.Atoi(groups[1])
			if err != nil || !desiredPorts[port] {
				continue
			}
			return fmt.Errorf(
				"refusing redirect: port %d is still owned by %s (wanted by %s)",
				port,
				currentChain,
				chainName,
			)
		}
	}
	return nil
}

// configuredRedirectPorts is the complete set of logical and per-generation
// host ports owned by the block's current allocation. Ports omitted from this
// set are from a withdrawn allocation and can be removed from the block's own
// chain. Keep every allocated internal port, not just the one selected for the
// new deployment, because an older container may still be draining on it.
func (self *RunWorker) configuredRedirectPorts(
	externalPortsToInternalPort map[int]int,
) map[int]bool {
	configuredPorts := map[int]bool{}
	for externalPort, internalPort := range externalPortsToInternalPort {
		configuredPorts[externalPort] = true
		configuredPorts[internalPort] = true
	}
	if self.portBlocks != nil {
		for externalPort, internalPorts := range self.portBlocks.externalsToInternals {
			configuredPorts[externalPort] = true
			for _, internalPort := range internalPorts {
				configuredPorts[internalPort] = true
			}
		}
	}
	return configuredPorts
}

// Moves the block's DNAT rules, and an lb's or a host-pinned block's public
// and SNAT rules, to the candidate's internal ports, inserting each new rule
// before it removes the old. It returns an error only from its ownership
// check (validateRedirectPortOwnership: a port another chain owns, or a nat
// listing that failed), before it changes any rule; a command that fails once
// rules are changing panics. So deployContainerOverlap can stop a candidate
// whose redirect returned an error, when no lb_alt chain points at it.
func (self *RunWorker) redirect(
	externalPortsToInternalPort map[int]int,
	servicePortsToInternalPort map[int]int,
	deployedContainerId string,
) error {
	for protocol, protocolForwardPorts := range self.forwardPorts {
		for publicPort := range protocolForwardPorts {
			if _, conflict := externalPortsToInternalPort[publicPort]; conflict {
				panic(fmt.Errorf("%s forward port %d conflicts with an active external port", protocol, publicPort))
			}
		}
	}
	if err := self.validateRedirectPortOwnership(externalPortsToInternalPort); err != nil {
		return err
	}

	chainName := self.iptablesChainName()

	var containerIpv4 string
	var containerIpv6 string
	if self.hostNetworking {
		if self.dockerNetwork != nil {
			if self.dockerNetwork.ipv4 != nil {
				containerIpv4 = self.dockerNetwork.ipv4.interfaceIp
			}
			if self.dockerNetwork.ipv6 != nil {
				containerIpv6 = self.dockerNetwork.ipv6.interfaceIp
			}
		} else {
			if self.servicesDockerNetwork.ipv4 != nil {
				containerIpv4 = self.servicesDockerNetwork.ipv4.interfaceIp
			}
			if self.servicesDockerNetwork.ipv6 != nil {
				containerIpv6 = self.servicesDockerNetwork.ipv6.interfaceIp
			}
		}
	} else {
		if out, err := sudo2(
			[]string{"docker"},
			"inspect",
			"-f",
			"{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
			deployedContainerId,
		).Output(); err == nil {
			containerIpv4 = strings.TrimSpace(string(out))
		}

		if out, err := sudo2(
			[]string{"docker"},
			"inspect",
			"-f",
			"{{range.NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}",
			deployedContainerId,
		).Output(); err == nil {
			containerIpv6 = strings.TrimSpace(string(out))
		}
	}

	Err.Printf("Container ipv4='%s', ipv6='%s'\n", containerIpv4, containerIpv6)

	for _, protocol := range []string{"tcp", "udp"} {
		for _, networkConfig := range self.getNetworkConfigs() {

			if self.hostNetworking {
				// use DNAT
				// - forward to the external port
				// - forward to the internal port
				// use SNAT for udp
				// - map internal port to external ip:port instead of masquerade

				// dnat
				func() {
					existingPortsToInternalPorts := map[int]map[int]bool{}
					// Capture the pre-DNAT destination as well as the dport. Only
					// unscoped rules belong to the deployment-port pool. Public LB
					// aliases share this chain but are scoped to an interface IP and
					// are reconciled separately below.
					dnatRegex := regexp.MustCompile(
						"^\\s*DNAT\\s+\\S+\\s+(?:--\\s+)?\\S+\\s+(\\S+)\\s+" + protocol +
							"\\s+dpt:(\\d+)\\s+to:\\s*(\\S+)\\s*$",
					)
					if out, err := sudo2(networkConfig.iptablesCommand, "-t", "nat", "-L", chainName, "-n").Output(); err == nil {
						/*
						   Chain WARP-MAIN-LB-ENO9 (2 references)
						   target     prot opt source               destination
						   DNAT       tcp      ::/0                 2001:db8:3:52:200:5eff:fe00:5301  tcp dpt:443 to:[fd00:f1a4:349b:bc6e::3]:443
						   DNAT       tcp      ::/0                 2001:db8:3:52:200:5eff:fe00:5301  tcp dpt:80 to:[fd00:f1a4:349b:bc6e::3]:80
						*/
						for _, line := range strings.Split(string(out), "\n") {
							if groups := dnatRegex.FindStringSubmatch(line); groups != nil {
								wildcardDestination := "0.0.0.0/0"
								if networkConfig.ipv6 {
									wildcardDestination = "::/0"
								}
								if groups[1] != wildcardDestination {
									continue
								}
								destination := groups[3]

								destinationAddrPort, err := netip.ParseAddrPort(destination)
								if err != nil {
									Err.Printf("Invalid DNAT redirect destination, skipping: %s", destination)
								} else {
									var destinationIp string
									if networkConfig.ipv6 {
										destinationIp = containerIpv6
									} else {
										destinationIp = containerIpv4
									}

									switch destinationAddrPort.Addr().String() {
									case destinationIp:
										port, err := strconv.Atoi(groups[2])
										if err != nil {
											Err.Printf("Invalid DNAT port, skipping: %s\n", groups[2])
											continue
										}
										internalPort := int(destinationAddrPort.Port())
										internalPorts, ok := existingPortsToInternalPorts[port]
										if !ok {
											internalPorts = map[int]bool{}
											existingPortsToInternalPorts[port] = internalPorts
										}
										internalPorts[internalPort] = true
									}
								}
							}
						}
					}

					for port, internalPorts := range existingPortsToInternalPorts {
						for internalPort, _ := range internalPorts {
							Err.Printf("Found existing redirect: %d->%d\n", port, internalPort)
						}
					}

					redirectCmd := func(op string, externalPort int, internalPort int) *exec.Cmd {
						// var destinationIp string
						var destination string
						if networkConfig.ipv6 {
							if containerIpv6 == "" {
								panic("Container must have ipv6")
							}
							// destinationIp = containerIpv6
							destination = fmt.Sprintf("[%s]:%d", containerIpv6, internalPort)
						} else {
							if containerIpv4 == "" {
								panic("Container must have ipv4")
							}
							// destinationIp = containerIpv4
							destination = fmt.Sprintf("%s:%d", containerIpv4, internalPort)
						}

						return sudo2(
							networkConfig.iptablesCommand, "-t", "nat", op, chainName,
							"-p", protocol, "--dport", strconv.Itoa(externalPort),
							"-j", "DNAT", "--to-destination", destination,
						)
					}
					for externalPort, internalPort := range externalPortsToInternalPort {
						// do not add if already exists
						if err := runAndLog(redirectCmd("-C", internalPort, internalPort)); err != nil {
							if err := runAndLog(redirectCmd("-I", internalPort, internalPort)); err != nil {
								panic(err)
							}
						}
						if err := runAndLog(redirectCmd("-C", externalPort, internalPort)); err != nil {
							if err := runAndLog(redirectCmd("-I", externalPort, internalPort)); err != nil {
								panic(err)
							}
						}
					}
					// remove existing
					for externalPort, internalPort := range externalPortsToInternalPort {
						if existingInternalPorts, ok := existingPortsToInternalPorts[externalPort]; ok {
							for existingInternalPort, _ := range existingInternalPorts {
								if internalPort != existingInternalPort {
									for {
										cmd := redirectCmd("-D", existingInternalPort, existingInternalPort)
										if err := runAndLog(cmd); err != nil {
											break
										}
									}
									for {
										cmd := redirectCmd("-D", externalPort, existingInternalPort)
										if err := runAndLog(cmd); err != nil {
											break
										}
									}
								}
							}
						}
					}
					// Remove rules left by ports that disappeared from this block's
					// allocation. Previously Warp only updated ports that still
					// existed, so withdrawn Grafana rules could permanently steal a
					// port later allocated to Connect.
					configuredPorts := self.configuredRedirectPorts(externalPortsToInternalPort)
					for existingPort, existingInternalPorts := range existingPortsToInternalPorts {
						if configuredPorts[existingPort] {
							continue
						}
						for existingInternalPort := range existingInternalPorts {
							for {
								cmd := redirectCmd("-D", existingPort, existingInternalPort)
								if err := runAndLog(cmd); err != nil {
									break
								}
							}
						}
					}
				}()

				// FIXME detect and clean up
				// A Docker network can have IPv6 even when this public interface
				// has no IPv6 routing table. SNAT is meaningful only for a family
				// that has both sides; checking self.routingTable here used to enter
				// this branch for that IPv6 NetworkConfig and dereference its nil
				// routingTable after IPv6 DNAT had already been changed.
				if protocol == "udp" && networkConfig.routingTable != nil {

					// for externalPort, internalPort := range externalPortsToInternalPort {
					// 	runAndLog(sudo2(
					// 		networkConfig.iptablesCommand, "-t", "nat", "-I", "POSTROUTING",
					// 		"-p", protocol, "--sport", strconv.Itoa(internalPort),
					// 		"-j", "SNAT", "--to-source", fmt.Sprintf(":%d", externalPort),
					// 	))
					// }

					// snat
					func() {

						// Unlike the DNAT rules (which live in this block's own chain),
						// these SNAT rules share the global POSTROUTING chain with every
						// other service block on this host, and they all SNAT to the same
						// interface ip. Scope the parse to the internal ports this block
						// owns so `existingPortsToExternalPorts` only ever holds this
						// block's rules — otherwise cleanup below would delete other
						// blocks' active rules, dropping the source rewrite on their udp
						// return path (e.g. wg replies leave with the wrong source port
						// and the client silently drops the handshake).
						blockInternalPorts := map[int]bool{}
						if self.portBlocks != nil {
							for _, internalPorts := range self.portBlocks.externalsToInternals {
								for _, internalPort := range internalPorts {
									blockInternalPorts[internalPort] = true
								}
							}
						}

						existingPortsToExternalPorts := map[int]map[int]bool{}
						snatRegex := regexp.MustCompile("^\\s*SNAT\\s+.*\\s+" + protocol + "\\s+spt:(\\d+)\\s+to:\\s*(\\S+)\\s*$")
						if out, err := sudo2(networkConfig.iptablesCommand, "-t", "nat", "-L", "POSTROUTING", "-n").Output(); err == nil {
							/*
								Chain POSTROUTING (policy ACCEPT)
								target     prot opt source               destination
								SNAT       17   --  0.0.0.0/0            0.0.0.0/0            udp spt:14368 to::7172
								SNAT       17   --  0.0.0.0/0            0.0.0.0/0            udp spt:14338 to::7171
							*/
							for _, line := range strings.Split(string(out), "\n") {
								if groups := snatRegex.FindStringSubmatch(line); groups != nil {
									source := groups[2]

									sourceAddrPort, err := netip.ParseAddrPort(source)
									if err != nil {
										Err.Printf("Invalid SNAT redirect source, skipping: %s", source)
									} else {
										switch sourceAddrPort.Addr().String() {
										case networkConfig.routingTable.interfaceIp:
											port, err := strconv.Atoi(groups[1])
											if err != nil {
												Err.Printf("Invalid SNAT port, skipping: %s\n", groups[1])
												continue
											}
											if !blockInternalPorts[port] {
												// another service block's rule (shared POSTROUTING chain)
												continue
											}
											externalPort := int(sourceAddrPort.Port())
											externalPorts, ok := existingPortsToExternalPorts[port]
											if !ok {
												externalPorts = map[int]bool{}
												existingPortsToExternalPorts[port] = externalPorts
											}
											externalPorts[externalPort] = true
										}
									}
								}
							}
						}

						for port, externalPorts := range existingPortsToExternalPorts {
							for externalPort, _ := range externalPorts {
								Err.Printf("Found existing source redirect: %d->%d\n", port, externalPort)
							}
						}

						sourceRedirectCmd := func(op string, externalPort int, internalPort int) *exec.Cmd {
							return sudo2(
								networkConfig.iptablesCommand, "-t", "nat", op, "POSTROUTING",
								"-o", networkConfig.routingTable.interfaceName,
								"-p", protocol, "--sport", strconv.Itoa(internalPort),
								"-j", "SNAT", "--to-source", net.JoinHostPort(networkConfig.routingTable.interfaceIp, strconv.Itoa(externalPort)),
							)
						}

						for externalPort, internalPort := range externalPortsToInternalPort {
							if err := runAndLog(sourceRedirectCmd("-C", externalPort, internalPort)); err != nil {
								if err := runAndLog(sourceRedirectCmd("-I", externalPort, internalPort)); err != nil {
									panic(err)
								}
							}
						}
						// remove existing with changed external port
						for externalPort, internalPort := range externalPortsToInternalPort {
							if existingExternalPorts, ok := existingPortsToExternalPorts[internalPort]; ok {
								for existingExternalPort, _ := range existingExternalPorts {
									if externalPort != existingExternalPort {
										for {
											cmd := sourceRedirectCmd("-D", existingExternalPort, internalPort)
											if err := runAndLog(cmd); err != nil {
												break
											}
										}
									}
								}
							}
						}
						// remove stale rules for internal ports no longer in use.
						// `existingPortsToExternalPorts` is already scoped to this block's
						// internal ports (see the parse above), so this never touches
						// another block's rules in the shared POSTROUTING chain.
						activeInternalPorts := map[int]bool{}
						for _, internalPort := range externalPortsToInternalPort {
							activeInternalPorts[internalPort] = true
						}
						for existingInternalPort, existingExternalPorts := range existingPortsToExternalPorts {
							if activeInternalPorts[existingInternalPort] {
								continue
							}
							for existingExternalPort, _ := range existingExternalPorts {
								for {
									cmd := sourceRedirectCmd("-D", existingExternalPort, existingInternalPort)
									if err := runAndLog(cmd); err != nil {
										break
									}
								}
							}
						}
					}()
				}
			} else {
				// use REDIR
				// find existing redirects and remove those for the owned external ports
				existingPortsToInternalPorts := map[int]map[int]bool{}
				redirectRegex := regexp.MustCompile("^\\s*REDIRECT\\s+.*\\s+" + protocol + "\\s+dpt:(\\d+)\\s+redir\\s+ports\\s+(\\d+)\\s*$")
				if out, err := sudo2(networkConfig.iptablesCommand, "-t", "nat", "-L", chainName, "-n").Output(); err == nil {
					/*
					   Chain WARP-LOCAL-LB-ENS837 (2 references)
					   target     prot opt source               destination
					   REDIRECT   tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:443 redir ports 7231
					   REDIRECT   tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:80 redir ports 7201
					*/
					for _, line := range strings.Split(string(out), "\n") {
						if groups := redirectRegex.FindStringSubmatch(line); groups != nil {
							port, err := strconv.Atoi(groups[1])
							if err != nil {
								Err.Printf("Invalid REDIRECT port, skipping: %s\n", groups[1])
								continue
							}
							internalPort, err := strconv.Atoi(groups[2])
							if err != nil {
								Err.Printf("Invalid REDIRECT internal port, skipping: %s\n", groups[2])
								continue
							}
							internalPorts, ok := existingPortsToInternalPorts[port]
							if !ok {
								internalPorts = map[int]bool{}
								existingPortsToInternalPorts[port] = internalPorts
							}
							internalPorts[internalPort] = true
						}
					}
				}

				Err.Printf("Existing redirects %v\n", existingPortsToInternalPorts)

				redirectCmd := func(op string, externalPort int, internalPort int) *exec.Cmd {
					return sudo2(
						networkConfig.iptablesCommand, "-t", "nat", op, chainName,
						"-p", protocol, "-m", protocol, "--dport", strconv.Itoa(externalPort),
						"-j", "REDIRECT", "--to-ports", strconv.Itoa(internalPort),
					)
				}
				for externalPort, internalPort := range externalPortsToInternalPort {
					// do not add if already exists
					if err := runAndLog(redirectCmd("-C", externalPort, internalPort)); err != nil {
						if err := runAndLog(redirectCmd("-I", externalPort, internalPort)); err != nil {
							panic(err)
						}
					}
				}
				// remove existing
				for externalPort, internalPort := range externalPortsToInternalPort {
					if existingInternalPorts, ok := existingPortsToInternalPorts[externalPort]; ok {
						for existingInternalPort, _ := range existingInternalPorts {
							if internalPort != existingInternalPort {
								for {
									cmd := redirectCmd("-D", externalPort, existingInternalPort)
									if err := runAndLog(cmd); err != nil {
										break
									}
								}
							}
						}
					}
				}
				configuredPorts := self.configuredRedirectPorts(externalPortsToInternalPort)
				for existingPort, existingInternalPorts := range existingPortsToInternalPorts {
					if configuredPorts[existingPort] {
						continue
					}
					for existingInternalPort := range existingInternalPorts {
						for {
							cmd := redirectCmd("-D", existingPort, existingInternalPort)
							if err := runAndLog(cmd); err != nil {
								break
							}
						}
					}
				}
			}

			// the lb publishes the ports it fronts; a host-pinned block publishes
			// the public udp and tcp ports it owns. Both use one interface-scoped
			// dnat so the original source tuple survives and the container binds
			// only the allocated port.
			if (self.service == "lb" || 0 < len(self.externalUdpPorts) || 0 < len(self.externalTcpPorts)) && networkConfig.routingTable != nil {
				existingPortsToDestinations := map[int]map[string]bool{}
				// Parse only rules scoped to this interface address. Unscoped
				// deployment-pool DNATs share the block chain and must not be
				// mistaken for stale public aliases during reconciliation. The
				// legacy IPv4 renderer includes an `opt` column (`--`) while the
				// nft-backed IPv6 renderer used on some hosts omits it entirely.
				dnatRegex := regexp.MustCompile(
					"^\\s*DNAT\\s+\\S+\\s+(?:--\\s+)?\\S+\\s+(\\S+)\\s+" + protocol +
						"\\s+dpt:(\\d+)\\s+to:\\s*(\\S+)\\s*$",
				)
				if out, err := sudo2(networkConfig.iptablesCommand, "-t", "nat", "-L", chainName, "-n").Output(); err == nil {
					/*
					   Chain WARP-MAIN-LB-ENO9 (2 references)
					   target     prot opt source               destination
					   DNAT       tcp      ::/0                 2001:db8:3:52:200:5eff:fe00:5301  tcp dpt:443 to:[fd00:f1a4:349b:bc6e::3]:443
					   DNAT       tcp      ::/0                 2001:db8:3:52:200:5eff:fe00:5301  tcp dpt:80 to:[fd00:f1a4:349b:bc6e::3]:80
					*/
					for _, line := range strings.Split(string(out), "\n") {
						if groups := dnatRegex.FindStringSubmatch(line); groups != nil {
							if !iptablesDestinationMatchesInterface(groups[1], networkConfig.routingTable.interfaceIp) {
								continue
							}
							publicPort, err := strconv.Atoi(groups[2])
							if err != nil {
								Err.Printf("Invalid DNAT lb port, skipping: %s\n", groups[2])
								continue
							}
							destination := groups[3]
							if _, err := netip.ParseAddrPort(destination); err != nil {
								Err.Printf("Invalid DNAT destination, skipping: %s", destination)
								continue
							}
							destinations, ok := existingPortsToDestinations[publicPort]
							if !ok {
								destinations = map[string]bool{}
								existingPortsToDestinations[publicPort] = destinations
							}
							destinations[destination] = true
						}
					}
				}

				Err.Printf("Existing destinations %v\n", existingPortsToDestinations)

				containerDestination := func(servicePort int) string {
					var destinationPort int
					if self.hostNetworking {
						var ok bool
						destinationPort, ok = servicePortsToInternalPort[servicePort]
						if !ok {
							panic(fmt.Errorf("Host port not found for service port %d", servicePort))
						}
					} else {
						destinationPort = servicePort
					}
					if networkConfig.ipv6 {
						if containerIpv6 == "" {
							panic("Container must have ipv6")
						}
						return fmt.Sprintf("[%s]:%d", containerIpv6, destinationPort)
					} else {
						if containerIpv4 == "" {
							panic("Container must have ipv4")
						}
						return fmt.Sprintf("%s:%d", containerIpv4, destinationPort)
					}
				}

				// Redirect traffic addressed to one exact interface and public
				// port. This preserves the original source tuple for NGINX PPv2.
				publicRedirectCmd := func(op string, publicPort int, destination string) *exec.Cmd {
					// use dnat to the container ip and service port to work around the docker issue of masking the remote ip
					// https://github.com/docker/docs/issues/17312

					return sudo2(
						networkConfig.iptablesCommand, "-t", "nat", op, chainName,
						"-p", protocol, "-m", protocol, "-d", networkConfig.routingTable.interfaceIp, "--dport", strconv.Itoa(publicPort),
						"-j", "DNAT", "--to-destination", destination,
					)
				}
				var publicPortTargets map[int]int
				var err error
				if self.service == "lb" {
					publicPortTargets, err = publicPortServiceTargets(
						protocol,
						servicePortsToInternalPort,
						self.forwardPorts,
						self.privateServicePorts,
					)
				} else {
					publicPortTargets, err = externalPortServiceTargets(
						protocol,
						map[string]map[int]bool{
							"tcp": self.externalTcpPorts,
							"udp": self.externalUdpPorts,
						},
						self.forwardPorts,
						servicePortsToInternalPort,
					)
				}
				if err != nil {
					panic(err)
				}
				if self.service == "lb" {
					// a host-pinned block on this host owns these public ports
					reservedPorts := map[string]map[int]bool{
						"tcp": self.reservedTcpPorts,
						"udp": self.reservedUdpPorts,
					}
					for reservedPort := range reservedPorts[protocol] {
						delete(publicPortTargets, reservedPort)
					}
				}
				desiredDestinations := map[int]string{}
				for publicPort, servicePort := range publicPortTargets {
					// do not add if already exists
					destination := containerDestination(servicePort)
					desiredDestinations[publicPort] = destination
					if err := runAndLog(publicRedirectCmd("-C", publicPort, destination)); err != nil {
						if err := runAndLog(publicRedirectCmd("-I", publicPort, destination)); err != nil {
							panic(err)
						}
					}
				}

				// Remove every stale public rule owned by this interface chain,
				// including a withdrawn forward alias and the formerly direct
				// target port. New rules are inserted first for atomic rollout.
				for publicPort, existingDestinationsMap := range existingPortsToDestinations {
					desiredDestination := desiredDestinations[publicPort]
					for existingDestination := range existingDestinationsMap {
						if desiredDestination != existingDestination {
							for {
								cmd := publicRedirectCmd("-D", publicPort, existingDestination)
								if err := runAndLog(cmd); err != nil {
									break
								}
							}
						}
					}
				}
			}
		}
	}

	return nil
}

// Builds the public-interface port to LB-service-port map. Any current forward
// target or rolling private port becomes forward-only. The extra private set
// preserves that property for the previous alias target while old LBs drain
// (for example, both 4053 and 8053 stay private while UDP/53 moves between
// them). Forward aliases are published on both address families, since the
// stream listeners they reach are dual-stack; their targets stay private on
// both.
//
// This is the map of an nginx interface only. An lb_alt interface runs no
// nginx, and its lb unit never deploys (deployContainerOverlap), so this map
// never applies there: its public ports reach connect's sockets by
// services.LbAltPublicPortTable, which publishes the forward target 4053 too
// and nothing on udp 80. A rollback (lb_alt: false) restores this map.
func publicPortServiceTargets(
	protocol string,
	servicePortsToInternalPort map[int]int,
	forwardPorts map[string]map[int]int,
	privateServicePorts map[int]bool,
) (map[int]int, error) {
	forwardTargets := map[int]bool{}
	for servicePort := range privateServicePorts {
		if servicePort < 1 || 65535 < servicePort {
			return nil, fmt.Errorf("invalid private service port %d", servicePort)
		}
		if _, ok := servicePortsToInternalPort[servicePort]; !ok {
			return nil, fmt.Errorf("private service port %d is not active on the lb", servicePort)
		}
		forwardTargets[servicePort] = true
	}
	for configuredProtocol, protocolForwardPorts := range forwardPorts {
		if configuredProtocol != "tcp" && configuredProtocol != "udp" {
			return nil, fmt.Errorf("invalid forward protocol %q", configuredProtocol)
		}
		for publicPort, servicePort := range protocolForwardPorts {
			if publicPort < 1 || 65535 < publicPort || servicePort < 1 || 65535 < servicePort {
				return nil, fmt.Errorf("invalid %s forward %d->%d", configuredProtocol, publicPort, servicePort)
			}
			if publicPort == servicePort {
				return nil, fmt.Errorf("identity %s forward %d->%d", configuredProtocol, publicPort, servicePort)
			}
			if _, chained := protocolForwardPorts[servicePort]; chained {
				return nil, fmt.Errorf("chained %s forward %d->%d", configuredProtocol, publicPort, servicePort)
			}
			forwardTargets[servicePort] = true
		}
	}

	publicTargets := map[int]int{}
	for servicePort := range servicePortsToInternalPort {
		if !forwardTargets[servicePort] {
			publicTargets[servicePort] = servicePort
		}
	}

	for publicPort, servicePort := range forwardPorts[protocol] {
		if _, ok := servicePortsToInternalPort[servicePort]; !ok {
			return nil, fmt.Errorf("%s forward %d->%d targets an inactive lb service port", protocol, publicPort, servicePort)
		}
		if directServicePort, conflict := publicTargets[publicPort]; conflict {
			return nil, fmt.Errorf("%s forward %d->%d conflicts with direct service port %d", protocol, publicPort, servicePort, directServicePort)
		}
		publicTargets[publicPort] = servicePort
	}
	return publicTargets, nil
}

// Builds the public-interface port map of one protocol for a host-pinned block
// that owns public ports of its own, external_udp_ports and external_tcp_ports
// keyed by protocol. The public port is the service port, so warp dnats it to
// the port the deploy allocated for that service port and the container binds
// only the allocated port. The block may also alias a public udp port to one of
// the udp ports it owns (external_udp_forward_ports, public 53 to whodis on
// 4053), rewritten by the same interface-scoped dnat on both address families;
// tcp has no aliases. Only the protocol's own claims are published, which
// leaves the same port number free for the lb on the other protocol unless the
// block claims it there too, as a dns edge does with 53.
func externalPortServiceTargets(
	protocol string,
	externalPorts map[string]map[int]bool,
	forwardPorts map[string]map[int]int,
	servicePortsToInternalPort map[int]int,
) (map[int]int, error) {
	publicTargets := map[int]int{}
	if 0 < len(forwardPorts["tcp"]) {
		return nil, fmt.Errorf("a host-pinned block cannot alias tcp ports")
	}
	for publicPort := range externalPorts[protocol] {
		if publicPort < 1 || 65535 < publicPort {
			return nil, fmt.Errorf("invalid external %s port %d", protocol, publicPort)
		}
		if _, ok := servicePortsToInternalPort[publicPort]; !ok {
			return nil, fmt.Errorf("external %s port %d has no allocated host port", protocol, publicPort)
		}
		publicTargets[publicPort] = publicPort
	}
	if protocol != "udp" {
		return publicTargets, nil
	}
	externalUdpPorts := externalPorts["udp"]
	for publicPort, servicePort := range forwardPorts["udp"] {
		if publicPort < 1 || 65535 < publicPort || servicePort < 1 || 65535 < servicePort {
			return nil, fmt.Errorf("invalid external udp forward %d->%d", publicPort, servicePort)
		}
		if !externalUdpPorts[servicePort] {
			return nil, fmt.Errorf("external udp forward %d->%d targets a port the block does not own", publicPort, servicePort)
		}
		if externalUdpPorts[publicPort] {
			return nil, fmt.Errorf("external udp forward %d->%d rewrites a port the block owns", publicPort, servicePort)
		}
		if _, ok := servicePortsToInternalPort[servicePort]; !ok {
			return nil, fmt.Errorf("external udp forward %d->%d targets a port with no allocated host port", publicPort, servicePort)
		}
		publicTargets[publicPort] = servicePort
	}
	return publicTargets, nil
}

func iptablesDestinationMatchesInterface(destination string, interfaceIp string) bool {
	want, err := netip.ParseAddr(interfaceIp)
	if err != nil {
		return false
	}
	if destinationAddr, err := netip.ParseAddr(destination); err == nil {
		return destinationAddr == want
	}
	if destinationPrefix, err := netip.ParsePrefix(destination); err == nil {
		return destinationPrefix.Bits() == want.BitLen() && destinationPrefix.Addr() == want
	}
	return false
}

func (self *RunWorker) prune() {
	// ignore errors
	cmd := docker(
		"container",
		"prune",
		"-f",
		// restict to containers labeled with <env>-<service>-<block>
		"--filter", fmt.Sprintf("label=%s-%s-%s", self.env, self.service, self.block),
	)
	runAndLog(cmd)
	// the route files of the removed containers go with them
	self.removeLbAltWorkerRouteFiles()
}

type ContainerList = []*Container

type Container struct {
	ContainerId string           `json:"Id"`
	HostConfig  *HostConfig      `json:"HostConfig"`
	Config      *ContainerConfig `json:"Config"`
}

type ContainerConfig struct {
	Env []string `json:"Env"`
}

type HostConfig struct {
	PortBindings map[string][]*PortBinding `json:"PortBindings"`
}

type PortBinding struct {
	HostIp   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// internal port -> running container_id for all running containers
func (self *RunWorker) findRunningContainers() (map[int]string, error) {
	psCmd := docker("ps", "--format", "{{.ID}}")
	out, err := retirementCommandOutput(self.retirementContext(), psCmd)
	if err != nil {
		return nil, err
	}

	outStr := strings.TrimSpace(string(out))
	if outStr == "" {
		// no containers running
		return map[int]string{}, nil
	}

	containerIds := strings.Split(outStr, "\n")
	inspectCmd := docker("inspect", containerIds...)
	out, err = retirementCommandOutput(self.retirementContext(), inspectCmd)
	if err != nil {
		return nil, err
	}

	var containerList ContainerList
	err = json.Unmarshal(out, &containerList)
	if err != nil {
		return nil, err
	}

	runningContainers := map[int]string{}

	for _, container := range containerList {
		for _, portBindings := range container.HostConfig.PortBindings {
			for _, portBinding := range portBindings {
				internalPort, err := strconv.Atoi(portBinding.HostPort)
				if err != nil {
					return nil, err
				}
				runningContainers[internalPort] = container.ContainerId
			}
		}
	}

	return runningContainers, nil
}

type PortBlocks struct {
	externalsToInternals map[int][]int
	externalsToService   map[int]int
}

func newForwardPorts() map[string]map[int]int {
	return map[string]map[int]int{
		"tcp": {},
		"udp": {},
	}
}

// parseForwardPorts parses protocol:public:service aliases. The production
// generator emits a sorted, validated string, but the runtime rejects malformed
// hand-written units too rather than constructing an unexpectedly broad rule.
func parseForwardPorts(forwardPortsStr string) map[string]map[int]int {
	forwardPorts := newForwardPorts()
	if forwardPortsStr == "" {
		return forwardPorts
	}
	for _, forwardPortStr := range strings.Split(forwardPortsStr, ";") {
		parts := strings.Split(forwardPortStr, ":")
		if len(parts) != 3 {
			panic(fmt.Sprintf("Forward port must be protocol:publicport:serviceport (%s)", forwardPortStr))
		}
		protocol := parts[0]
		protocolPorts, ok := forwardPorts[protocol]
		if !ok {
			panic(fmt.Sprintf("Forward port protocol must be tcp or udp (%s)", protocol))
		}
		publicPort, err := strconv.Atoi(parts[1])
		if err != nil || publicPort < 1 || 65535 < publicPort {
			panic(fmt.Sprintf("Forward public port must be in 1..65535 (%s)", parts[1]))
		}
		servicePort, err := strconv.Atoi(parts[2])
		if err != nil || servicePort < 1 || 65535 < servicePort {
			panic(fmt.Sprintf("Forward service port must be in 1..65535 (%s)", parts[2]))
		}
		if _, duplicate := protocolPorts[publicPort]; duplicate {
			panic(fmt.Sprintf("Forward port repeats %s/%d", protocol, publicPort))
		}
		protocolPorts[publicPort] = servicePort
	}
	return forwardPorts
}

// Parses a comma-separated port specification into a set. The production
// generator emits a sorted, validated string, but a hand-written unit is
// rejected here too rather than installing an unexpectedly broad rule.
func parsePortSet(name string, portsStr string) map[int]bool {
	ports := map[int]bool{}
	if portsStr == "" {
		return ports
	}
	expandedPorts, err := expandPorts(portsStr)
	if err != nil {
		panic(fmt.Sprintf("Invalid %s ports (%s): %s", name, portsStr, err))
	}
	for _, port := range expandedPorts {
		if port < 1 || 65535 < port {
			panic(fmt.Sprintf("%s port must be in 1..65535 (%d)", name, port))
		}
		if ports[port] {
			panic(fmt.Sprintf("%s port repeats %d", name, port))
		}
		ports[port] = true
	}
	return ports
}

// Parses a comma-separated port specification for compatibility listeners
// that must remain private while the preceding LB generation drains.
func parsePrivatePorts(privatePortsStr string) map[int]bool {
	privateServicePorts := map[int]bool{}
	if privatePortsStr == "" {
		return privateServicePorts
	}
	ports, err := expandPorts(privatePortsStr)
	if err != nil {
		panic(fmt.Sprintf("Invalid private ports (%s): %s", privatePortsStr, err))
	}
	for _, port := range ports {
		if port < 1 || 65535 < port {
			panic(fmt.Sprintf("Private port must be in 1..65535 (%d)", port))
		}
		if privateServicePorts[port] {
			panic(fmt.Sprintf("Private port repeats %d", port))
		}
		privateServicePorts[port] = true
	}
	return privateServicePorts
}

// service:external::p-P,p;service:external:...
func parsePortBlocks(portBlocksStr string) *PortBlocks {
	externalsToInternals := map[int][]int{}
	externalsToService := map[int]int{}

	externalStrs := strings.Split(portBlocksStr, ";")
	for _, externalStr := range externalStrs {
		externalStrSplit := strings.SplitN(externalStr, ":", 3)
		servicePort, err := strconv.Atoi(externalStrSplit[0])
		if err != nil {
			panic(fmt.Sprintf("Port block must be int serviceport:externalport:portlist (%s)", externalStrSplit[0]))
		}
		externalPort, err := strconv.Atoi(externalStrSplit[1])
		if err != nil {
			panic(fmt.Sprintf("Port block must be int serviceport:externalport:portlist (%s)", externalStrSplit[0]))
		}

		internalPorts, err := expandPorts(externalStrSplit[2])
		if err != nil {
			panic(err)
		}
		externalsToInternals[externalPort] = internalPorts
		externalsToService[externalPort] = servicePort
	}
	return &PortBlocks{
		externalsToInternals: externalsToInternals,
		externalsToService:   externalsToService,
	}
}

type NetworkInterface struct {
	interfaceName    string
	interfaceIp      string
	interfaceSubnet  string
	interfaceGateway string
}

type NetworkConfig struct {
	ipv6            bool
	routingTable    *NetworkInterface
	dockerNetwork   *NetworkInterface
	ipCommand       []string
	iptablesCommand []string
}

func getNetworkConfigs(routingTable *RoutingTable, dockerNetwork *DockerNetwork) []*NetworkConfig {
	networkConfigs := []*NetworkConfig{}

	var routingTableIpv4 *NetworkInterface
	var routingTableIpv6 *NetworkInterface
	var dockerNetworkIpv4 *NetworkInterface
	var dockerNetworkIpv6 *NetworkInterface
	if routingTable != nil {
		routingTableIpv4 = routingTable.ipv4
		routingTableIpv6 = routingTable.getIpv6()
	}
	if dockerNetwork != nil {
		if dockerNetwork.ipv4 != nil {
			dockerNetworkIpv4 = dockerNetwork.ipv4
		}
		if dockerNetwork.ipv6 != nil {
			dockerNetworkIpv6 = dockerNetwork.ipv6
		}
	}

	if dockerNetworkIpv4 != nil {
		// ipv4
		networkConfigs = append(networkConfigs, &NetworkConfig{
			ipv6:            false,
			routingTable:    routingTableIpv4,
			dockerNetwork:   dockerNetworkIpv4,
			ipCommand:       []string{"ip"},
			iptablesCommand: []string{"iptables"},
		})
	}
	if dockerNetworkIpv6 != nil {
		// ipv6
		networkConfigs = append(networkConfigs, &NetworkConfig{
			ipv6:            true,
			routingTable:    routingTableIpv6,
			dockerNetwork:   dockerNetworkIpv6,
			ipCommand:       []string{"ip", "-6"},
			iptablesCommand: []string{"ip6tables"},
		})
	}
	return networkConfigs
}

// local docker is always ipv4
type DockerNetwork struct {
	networkName string
	ipv4        *NetworkInterface
	ipv6        *NetworkInterface
}

func parseDockerNetwork(dockerNetworkStr string) *DockerNetwork {
	// for docker the interface name is the network name
	networkName := dockerNetworkStr

	v4NetworkInterface, v6NetworkInterface := requireNetworkInterfaceIpv4OptionalIpv6(networkName)

	return &DockerNetwork{
		networkName: networkName,
		ipv4:        v4NetworkInterface,
		ipv6:        v6NetworkInterface,
	}
}

// The policy routing table of a routed interface (--rttable), with the
// interface's addresses. Only the IPv6 address changes once parsed: the
// routing reconcile on Run's goroutine sets it when it appears late
// (refreshMissingRoutingTableIpv6), while retirement goroutines read the
// table (getNetworkConfigs), so it is read and set under stateLock, through
// getIpv6 and setIpv6.
type RoutingTable struct {
	interfaceName string
	tableNumber   int
	tableName     string
	ipv4          *NetworkInterface

	stateLock sync.Mutex
	ipv6      *NetworkInterface
}

// The interface's IPv6 address, nil while it has none the table took.
func (self *RoutingTable) getIpv6() *NetworkInterface {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ipv6
}

// Sets the interface's IPv6 address.
func (self *RoutingTable) setIpv6(ipv6 *NetworkInterface) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ipv6 = ipv6
}

// interface:rt_table_name
// inspect the local interface for the ip address
func parseRoutingTable(routingTableStr string) *RoutingTable {
	// an unreadable file lists no table, which the parse refuses
	rtTables, _ := os.ReadFile("/etc/iproute2/rt_tables")
	return parseRoutingTableWith(routingTableStr, rtTables, getNetworkInterfaces)
}

// Parses --rttable, interface:table, with the table's name from rtTables, the
// contents of /etc/iproute2/rt_tables, and the interface's addresses from
// networkInterfaces. The interface needs exactly one IPv4 address. Its IPv6
// address is its one global address: with several, as during a renumbering,
// the table cannot choose, so it starts without IPv6, logged, as the routing
// reconcile's refresh leaves such an interface, and that refresh
// (refreshMissingRoutingTableIpv6) adopts the address once the interface has
// exactly one. Several used to panic, which stopped the unit, IPv4 and all.
// Panics on a malformed flag, an unknown table, a failed lookup or an IPv4
// count other than one.
func parseRoutingTableWith(
	routingTableStr string,
	rtTables []byte,
	networkInterfaces func(string) ([]*NetworkInterface, []*NetworkInterface, error),
) *RoutingTable {
	routingTableStrSplit := strings.SplitN(routingTableStr, ":", 2)
	interfaceName := routingTableStrSplit[0]
	tableNumber, err := strconv.Atoi(routingTableStrSplit[1])
	if err != nil {
		panic(err)
	}

	tableNames := map[int]string{}
	tableNameRegex := regexp.MustCompile("^\\s*(\\d+)\\s+(\\S+)\\s*$")
	for _, line := range strings.Split(string(rtTables), "\n") {
		if groups := tableNameRegex.FindStringSubmatch(line); groups != nil {
			tableNumber, err := strconv.Atoi(groups[1])
			if err != nil {
				panic("Bad rt_tables entry.")
			}
			tableName := groups[2]
			tableNames[tableNumber] = tableName
		}
	}

	tableName, ok := tableNames[tableNumber]
	if !ok {
		panic(fmt.Sprintf("Routing table %d does not exist.", tableNumber))
	}

	ipv4NetworkInterfaces, ipv6NetworkInterfaces, err := networkInterfaces(interfaceName)
	if err != nil {
		panic(err)
	}
	switch len(ipv4NetworkInterfaces) {
	case 0:
		panic(fmt.Errorf("Could not map docker interface %s to interface", interfaceName))
	case 1:
	default:
		panic(fmt.Errorf("More than one v4 network attached to interface %s", interfaceName))
	}
	var ipv6NetworkInterface *NetworkInterface
	switch len(ipv6NetworkInterfaces) {
	case 0:
	case 1:
		ipv6NetworkInterface = ipv6NetworkInterfaces[0]
	default:
		Err.Printf(
			"Routing interface %s has %d global IPv6 addresses; starting without IPv6 until it has one\n",
			interfaceName,
			len(ipv6NetworkInterfaces),
		)
	}

	return &RoutingTable{
		interfaceName: interfaceName,
		tableNumber:   tableNumber,
		tableName:     tableName,
		ipv4:          ipv4NetworkInterfaces[0],
		ipv6:          ipv6NetworkInterface,
	}
}

// one ipv4
// zero or one ipv6
func requireNetworkInterfaceIpv4OptionalIpv6(interfaceName string) (*NetworkInterface, *NetworkInterface) {
	v4NetworkInterfaces, v6NetworkInterfaces, err := getNetworkInterfaces(interfaceName)
	if err != nil {
		panic(err)
	}

	// v4 must be present
	var v4NetworkInterface *NetworkInterface
	if len(v4NetworkInterfaces) == 0 {
		panic(errors.New(fmt.Sprintf("Could not map docker interface %s to interface", interfaceName)))
	} else if 1 < len(v4NetworkInterfaces) {
		panic(errors.New(fmt.Sprintf("More than one v4 network attached to interface %s", interfaceName)))
	} else {
		v4NetworkInterface = v4NetworkInterfaces[0]
	}

	var v6NetworkInterface *NetworkInterface
	if 0 == len(v6NetworkInterfaces) {
		v6NetworkInterface = nil
	} else if 1 < len(v6NetworkInterfaces) {
		panic(errors.New(fmt.Sprintf("More than one v6 network attached to interface %s", interfaceName)))
	} else {
		v6NetworkInterface = v6NetworkInterfaces[0]
	}

	return v4NetworkInterface, v6NetworkInterface
}

func getNetworkInterfaces(interfaceName string) ([]*NetworkInterface, []*NetworkInterface, error) {
	// see https://github.com/golang/go/issues/12551

	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("Could not find interface for %s: %s", interfaceName, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("Could not find interface addresses for %s: %s", interfaceName, err)
	}

	v4NetworkInterfaces := []*NetworkInterface{}
	v6NetworkInterfaces := []*NetworkInterface{}

	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalMulticast() || ipNet.IP.IsLinkLocalUnicast() {
			continue
		}

		zeroedIpNet := net.IPNet{
			IP:   ipNet.IP.Mask(ipNet.Mask),
			Mask: ipNet.Mask,
		}

		gateway := gateway(zeroedIpNet)

		networkInterface := &NetworkInterface{
			interfaceName:    interfaceName,
			interfaceIp:      ipNet.IP.String(),
			interfaceSubnet:  zeroedIpNet.String(),
			interfaceGateway: gateway.String(),
		}

		if ipNet.IP.To4() != nil {
			v4NetworkInterfaces = append(v4NetworkInterfaces, networkInterface)
		} else if ipNet.IP.To16() != nil {
			v6NetworkInterfaces = append(v6NetworkInterfaces, networkInterface)
		}
	}

	for _, v4NetworkInterface := range v4NetworkInterfaces {
		Err.Printf(
			"%s ipv4=%s ipv4_subnet=%s ipv4_gateway=%s\n",
			v4NetworkInterface.interfaceName,
			v4NetworkInterface.interfaceIp,
			v4NetworkInterface.interfaceSubnet,
			v4NetworkInterface.interfaceGateway,
		)
	}
	for _, v6NetworkInterface := range v6NetworkInterfaces {
		Err.Printf(
			"%s ipv6=%s ipv6_subnet=%s ipv6_gateway=%s\n",
			v6NetworkInterface.interfaceName,
			v6NetworkInterface.interfaceIp,
			v6NetworkInterface.interfaceSubnet,
			v6NetworkInterface.interfaceGateway,
		)
	}

	return v4NetworkInterfaces, v6NetworkInterfaces, nil
}

type KillWorker struct {
	containerId  string
	killTimeout  time.Duration
	stopDeadline time.Time
}

func NewKillWorker(containerId string) *KillWorker {
	return &KillWorker{
		containerId: containerId,
		killTimeout: KillTimeout,
	}
}

func NewDrainWorker(containerId string) *KillWorker {
	return &KillWorker{
		containerId: containerId,
		killTimeout: DrainTimeout,
	}
}

func (self *KillWorker) Run() error {
	return self.run(context.Background())
}

func (self *KillWorker) run(ctx context.Context) error {
	var retirementErrors []error
	if err := runRetirementCommand(ctx, retirementCommandTimeout, docker(
		"update", "--restart=no", self.containerId,
	)); err != nil {
		retirementErrors = append(retirementErrors, fmt.Errorf("disable restart for container %s: %w", self.containerId, err))
	}

	if self.stopDeadline.IsZero() {
		self.stopDeadline = time.Now().Add(self.killTimeout)
	}
	// Failed RPCs must not restart the full graceful drain on every retry.
	remaining := max(time.Duration(0), time.Until(self.stopDeadline))
	seconds := int((remaining + time.Second - 1) / time.Second)
	if err := runRetirementCommand(ctx, time.Duration(seconds)*time.Second+retirementCommandTimeout, docker(
		"container", "stop", "-t", strconv.Itoa(seconds), self.containerId,
	)); err != nil {
		retirementErrors = append(retirementErrors, fmt.Errorf("stop container %s: %w", self.containerId, err))
	}
	if len(retirementErrors) != 0 && ctx.Err() == nil {
		if absent, err := retiredContainerAbsent(ctx, self.containerId); err != nil {
			retirementErrors = append(retirementErrors, fmt.Errorf("confirm container %s absence: %w", self.containerId, err))
		} else if absent {
			return nil
		}
	}
	return errors.Join(retirementErrors...)
}
