package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	// "encoding/json"
	"math"
	"net"
	"reflect"
	"sort"
	"strings"
	"time"

	// "syscall"
	// "os/signal"
	"errors"
	"log"
	"regexp"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/warp/services"
	"github.com/urnetwork/warp/warpctl/cloudwatchlogs"
	"github.com/urnetwork/warp/warpctl/dynamo"
	"github.com/urnetwork/warp/warpctl/loki"
	"github.com/urnetwork/warp/yamlerror"
	"golang.org/x/exp/maps"

	"github.com/coreos/go-semver/semver"
	"github.com/docopt/docopt-go"
)

// this value is set via the linker, e.g.
// -ldflags "-X main.Version=$WARP_VERSION-$WARP_VERSION_CODE"
var Version string

var Out *log.Logger
var Err *log.Logger

func init() {
	Out = log.New(os.Stdout, "", 0)
	Err = log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Lshortfile)
}

// important: repeated options and scalar options e.g. <block>... and <block>
//
//	cannot co-exist. Adding a repeated option changes all usage to a slice.
//	See https://github.com/docopt/docopt.go/issues/83
const usage = `Warp control. Fluid iteration and zero downtime continuous release.

Usage:
    warpctl init
        [--docker_namespace=<docker_namespace>]
        [--dockerhub_username=<dockerhub_username>]
        [--dockerhub_token=<dockerhub_token>]
        [--vault_home=<vault_home>]
        [--config_home=<config_home>]
        [--site_home=<site_home>]
    warpctl stage version (local | sync | next (beta | release) --message=<message>)
    warpctl build <env> <Makefile> [--config_restart=<config_restart>]
    warpctl import <env> <image> [--service_name=<service_name>]
    warpctl deploy <env> <service>
        (latest-local | latest-beta | latest | <version>)
        (<blocks>... | --percent=<percent>)
        [--only-older] [--initialize-unset] [--timeout=<timeout>]
        [--preflight] [--allow-missing-image]
        [--set-latest]
    warpctl deploy-local <env> <service> [--percent=<percent>]
    warpctl deploy-beta <env> <service> [--percent=<percent>]
    warpctl deploy-release <env> <service> [--percent=<percent>]
    warpctl ls version [-b] [-d]
    warpctl ls version-code
    warpctl ls docker-namespace
    warpctl ls services [<env>]
    warpctl ls config-services <env>
    warpctl ls service-blocks [<env> [<service>]]
    warpctl ls versions <env> [<service> [<blocks>...]] [--sample | --repo]
    warpctl lb blocks <env>
    warpctl lb hosts <env>
        [--envalias=<envalias>]
    warpctl lb create-config <env> [<block>]
        [--envalias=<envalias>]
        [--out=<outdir>]
    warpctl service docker-networks <env>
    warpctl service routing-tables <env>
    warpctl service run <env> <service> <block>
        [--rttable=<rttable> --dockernet=<dockernet> --transparent=<transparent>]
        [--fwmark=<fwmark>]
        [--portblocks=<portblocks>]
        [--forwardports=<forwardports>]
        [--privateports=<privateports>]
        [--externaludpports=<externaludpports>]
        [--reservedudpports=<reservedudpports>]
        [--externaltcpports=<externaltcpports>]
        [--reservedtcpports=<reservedtcpports>]
        [--lbalt=<lbalt>]
        [--lbaltblocks=<lbaltblocks>]
        [--lbaltporthash=<lbaltporthash>]
        [--lbaltdnstcp=<lbaltdnstcp>]
        [--lbaltnets=<lbaltnets> --lbalthost=<lbalthost>]
        --services_dockernet=<services_dockernet>
        [--mount_vault=<mount_vault_mode>]
        [--mount_config=<mount_config_mode>]
        [--mount_site=<mount_site_mode>]
        [--mount_docker=<mount_docker_mode>]
        [--mount_data=<mount_data_mode>]
        [--mount_run=<mount_run_mode>]
        [--cap_net_admin=<cap_net_admin>]
        [--user=<user>]
        [--secret-file=<secret_file>...]
        [--status=<status_mode>]
        [--status-prefix=<status_prefix>]
        --domain=<domain>
        [--host_networking=<host_networking>]
        [--envvar=<envvar>...]
        [--arg=<arg>...]
        [--memory-limit=<bytes>]
        [--core-limit=<cores>]
        [--limit-exclude-subnets=<subnets>]
    warpctl service create-units <env> [<service> [<block>]]
        [--target_warp_home=<target_warp_home>]
        [--target_warpctl=<target_warpctl>]
        [--host_networking=<host_networking>]
        [--out=<outdir>]
    warpctl vyos hosts <env>
    warpctl vyos list-gateway-routes <env> [<router>]
    warpctl vyos update-settings <env> [<router>]
        --in=<indir>
    warpctl vyos create-config <env> [<router>]
        [--out=<outdir>]
    warpctl vyos create-migration <env> [<router>]
        --in=<indir>
        [--desired=<desired_dir>]
        [--out=<outdir>]
        [--commit-confirm=<minutes>]
    warpctl vyos compare-config <router>
        --desired=<desired_dir> --in=<indir>
    warpctl dns plan <env>
        [--envalias=<envalias>] [--domain=<domain>] [--host=<host>]
        [--skip-host=<skiphost>] [--country=<country>] [--undo-out=<path>]
        [--names=<names>] [--cloudflare-token-file=<path>]
    warpctl dns sync <env>
        [--envalias=<envalias>] [--domain=<domain>] [--host=<host>]
        [--skip-host=<skiphost>] [--country=<country>] [--undo-out=<path>]
        [--names=<names>] [--cloudflare-token-file=<path>]
    warpctl logs <env> <service> [<blocks>...]
        [--query=<query>] [--since=<since>] [--until=<until>] [--limit=<n>] [-f]
    	[--source=<source>] [--utc]
    warpctl certs issue <env> [--names=<names>] [--dns-resolvers=<resolvers>]
    warpctl oauth keygen <env> [--set=<set>]
    warpctl oauth promote <env> [--set=<set>]
    warpctl switches close <env> <switch>... --why=<why> [--yes] [--first]
    warpctl switches open <env> <switch>... --why=<why> [--percent=<percent>] [--yes] [--first]
    warpctl switches status <env>

Options:
    -h --help                  Show this screen.
    --version                  Show version.
    --docker_namespace=<docker_namespace>      Your docker namespace. Docker repos are namespace/env-service.
    --dockerhub_username=<dockerhub_username>  Your dockerhub username.
    --dockerhub_token=<dockerhub_token>        Your dockerhub token.
    --vault_home=<vault_home>  Secure vault home. On your dev host, the services.yml will live at <vault_home>/<env>/services.yml
    --config_home=<config_home>    Config home.
    --site_home=<site_home>        Site home. These are files that exist only on this host
    --message=<message>        Version stage message.
    --config_restart=<config_restart>  One of: yes, no. config-updater builds only. no writes config-updater.yml
                               (restart: false) into the config version, so a running block takes the config
                               at its next deploy instead of restarting for it, whatever its service version.
    --percent=<percent>        Deploy to a percent of blocks, ordered lexicographically with beta first.
                               The block count is rounded up to the nearest int. 
                               For switches open, the share of networks, 0 to 100, that the switch lets in; without it the share stays.
    -b                         Include the build timestamp in the version. Use this for builds.
    -d                         Docker safe version (converts + to -).
    --portblocks=<portblocks>
    --forwardports=<forwardports>  Protocol:public:service port aliases separated by semicolons.
    --privateports=<privateports>  Service ports kept off public interfaces during a rolling alias migration.
    --externaludpports=<externaludpports>  Public udp ports this host-pinned block publishes on the routed interface.
    --reservedudpports=<reservedudpports>  Public udp ports owned by another block on this host, which the lb must not publish.
    --externaltcpports=<externaltcpports>  Public tcp ports this host-pinned block publishes on the routed interface.
    --reservedtcpports=<reservedtcpports>  Public tcp ports owned by another block on this host, which the lb must not publish.
    --lbalt=<lbalt>            One of: true, false. On an lb block, true means connect fronts the interface (lb_alt): the unit keeps only its routing and the split across --lbaltblocks.
    --lbaltblocks=<lbaltblocks>  With --lbalt=true, the lb_alt service's blocks and weights, block:weight separated by semicolons.
    --lbaltporthash=<lbaltporthash>  With --lbalt=true, the source prefixes whose new tcp flows the split hashes by source address and port, separated by semicolons. Their udp flows, and every other source's flows, hash by source address alone.
    --lbaltdnstcp=<lbaltdnstcp>  One of: true, false. With --lbalt=true, whether the split takes tcp 53 beside udp 53, to connect's dns socket (lb.lb_alt_dns_tcp, W9).
    --lbaltnets=<lbaltnets>    On a block of the lb_alt service, every lb interface of the host and its docker network, interface:docker_network separated by semicolons.
    --lbalthost=<lbalthost>    With --lbaltnets, the host's key in services.yml, which names its lb interfaces there.
    --rttable=<rttable>
    --dockernet=<dockernet>
    --transparent=<transparent>
    --services_dockernet=<services_dockernet>  
    --mount_vault=<mount_vault_mode>           One of: no, yes
    --mount_config=<mount_config_mode>         One of: no, yes, root. Root mode allows the config to be written, e.g. the config-updater
    --mount_site=<mount_site_mode>             One of: no, yes
    --mount_docker=<mount_docker_mode>         Must be no. Docker API socket mounts are forbidden
    --mount_data=<mount_data_mode>             One of: no, yes. Mounts a persistent docker volume that survives redeploys
    --mount_run=<mount_run_mode>               One of: no, yes. Mounts the host's run directory, the dns signer's socket; connect and the dns signers alone
    --cap_net_admin=<cap_net_admin>             One of: no, yes. Grants the capability only to an explicitly marked service
    --user=<user>                               Numeric uid or uid:gid used to run the container
    --secret-file=<secret_file>                 Vault basename mounted read-only beneath /srv/warp/secrets, from the scoped vault home ($WARP_HOME/vault-scoped) when it is there, else the vault home
    --status=<status_mode>                     One of: no, standard
    --target_warp_home=<target_warp_home>      WARP_HOME for the unit.
    --outdir=<outdir>          Output dir.
    --in=<indir>               Input dir. For vyos create-migration and update-settings, the dir with each router's live configuration as <router>-live.config.
    --desired=<desired_dir>    Use the already-rendered <router>-config.boot in this dir for migration and protection, without reloading configuration. Requires an explicit router.
    --commit-confirm=<minutes>  Commit the vyos migration with commit-confirm, so the router reboots into its saved configuration unless the change is confirmed within this many minutes.
    --domain=<domain>          Only this registrar domain. For dns plan and sync.
    --skip-host=<skiphost>     A full run that holds this host's route53 records (its names, lb set members, any set with its address or its health check) and skips the cloudflare zones, e.g. a new edge whose front does not serve yet. For dns plan and sync.
    --country=<country>        Only this multi-answer country's answer in the route53 zones (e.g. RU): the A sets of the names it splits and the multi answer with its health checks. For dns plan and sync.
    --undo-out=<path>          With --country, write the route53 change batch that undoes the run at the names it splits, for aws route53 change-resource-record-sets. For dns plan and sync.
    --names=<names>            Comma-separated hostnames for certs issue, in place of every hostname of the env, e.g. new expose aliases, whose certificates must exist before they are added. Each must be under one of the env's domains. For dns plan and sync, only the records at these derived names in the cloudflare zones (e.g. a dns lb_ipv4_names or ech_names name kept by hand until now), skipping the route53 zones.
    --dns-resolvers=<resolvers>  Comma-separated host:port resolvers for certs issue, through which lego finds each domain's zone and checks its dns challenge, trying them in order; by default 9.9.9.9:53,8.8.8.8:53,1.1.1.1:53.
    --cloudflare-token-file=<path>  The file holding the cloudflare api token, else CLOUDFLARE_API_TOKEN or <WARP_HOME>/root/servers/cloudflare.
    --arg=<arg>                Arg to pass to the service binary.
    --only-older               Only update blocks with entirely older versions.
    --initialize-unset         Initialize absent deployment records without latest tags.
    --preflight                Read deployment guards and selectors, then exit before any mutation or announcement.
    --allow-missing-image      Only with --preflight: omit the future versioned-image check before building.
                               Exact same-version initializations are no-ops. Cannot use --set-latest.
    --repo                     List versions from the docker repo.
    --sample                   List versions from sampling deployed status (the method used by deploy).
    --timeout=<timeout>        Convergence timeout as a duration (default 120s).
                               0 promotes the version without polling; negative waits indefinitely.
    --query=<query>            Log query.
    --set=<set>                The oauth signer key set: mcp (mcp and legacy id tokens, no kid prefix), adm (admin tokens), svc (service tokens), id (edge login) or chg (TLS charge grants). The named sets use a kid prefix [default: mcp].
    --why=<why>                Why a switch is sent. It is kept beside the switch, for whoever finds it later.
    --yes                      Send the switches without asking.
    --first                    Send though the table holds no switches yet.
   	--since=<since>            Lookback duration (5m, 2h30m) or start timestamp. A timestamp carrying an offset or Z is read at that offset; one without is read in local time, or utc with --utc. A time with no date is today. Accepted: 2006-01-02T15:04:05.999-07:00, 2006-01-02T15:04:05.999, 2006-01-02 15:04, 2006-01-02, 15:04:05, 15:04
        --until=<until>            Exclusive RFC3339 source timestamp for a bounded Grafana search. A duration given to --since is relative to this end.
   	--limit=<n>                Lookback record count.
   	-f                         Tail the logs.
   	--source=<source>          Log source to read, one of: grafana, cloudwatch [default: grafana]
   	--utc                      Show log timestamps in utc instead of local time.
   	--set-latest               Set the default latest tag.
   	--host_networking=<host_networking>    One of yes, no. No uses the older isolated networking which is less efficient. [default: yes]
   	--memory-limit=<bytes>     Memory limit for the service. If not set, no memory limit will be used.
   	--core-limit=<cores>       Core limit for the service. If not set, not core limit will be used.
   	--limit-exclude-subnets=<subnets> Subnets to exclude from rate limits, semicolon separated.`

func main() {
	opts, err := docopt.ParseArgs(usage, os.Args[1:], Version)
	if err != nil {
		panic(err)
	}

	if init_, _ := opts.Bool("init"); init_ {
		initWarp(opts)
	} else if stage, _ := opts.Bool("stage"); stage {
		if version, _ := opts.Bool("version"); version {
			stageVersion(opts)
		}
	} else if build_, _ := opts.Bool("build"); build_ {
		build(opts)
	} else if import_, _ := opts.Bool("import"); import_ {
		importImage(opts)
	} else if deploy_, _ := opts.Bool("deploy"); deploy_ {
		deploy(opts)
	} else if deployLocal_, _ := opts.Bool("deploy-local"); deployLocal_ {
		deployLocal(opts)
	} else if deployBeta_, _ := opts.Bool("deploy-beta"); deployBeta_ {
		deployBeta(opts)
	} else if deployRelease_, _ := opts.Bool("deploy-release"); deployRelease_ {
		deployRelease(opts)
	} else if ls, _ := opts.Bool("ls"); ls {
		if namespace, _ := opts.Bool("docker-namespace"); namespace {
			Out.Printf("%s\n", getWarpState().warpSettings.RequireDockerNamespace())
		} else if version, _ := opts.Bool("version"); version {
			lsVersion(opts)
		} else if versionCode, _ := opts.Bool("version-code"); versionCode {
			lsVersionCode(opts)
		} else if configServices, _ := opts.Bool("config-services"); configServices {
			lsConfigServices(opts)
		} else if services, _ := opts.Bool("services"); services {
			lsServices(opts)
		} else if serviceBlocks, _ := opts.Bool("service-blocks"); serviceBlocks {
			lsServiceBlocks(opts)
		} else if versions, _ := opts.Bool("versions"); versions {
			lsVersions(opts)
		}
	} else if lb, _ := opts.Bool("lb"); lb {
		if blocks, _ := opts.Bool("blocks"); blocks {
			lbLsBlocks(opts)
		} else if hosts, _ := opts.Bool("hosts"); hosts {
			lbLsHosts(opts)
		} else if createConfig, _ := opts.Bool("create-config"); createConfig {
			lbCreateConfig(opts)
		}
	} else if service, _ := opts.Bool("service"); service {
		if run, _ := opts.Bool("run"); run {
			serviceRun(opts)
		} else if dockerNetworks_, _ := opts.Bool("docker-networks"); dockerNetworks_ {
			dockerNetworks(opts)
		} else if routingTables_, _ := opts.Bool("routing-tables"); routingTables_ {
			routingTables(opts)
		} else if createUnits_, _ := opts.Bool("create-units"); createUnits_ {
			createUnits(opts)
		}
	} else if vyos_, _ := opts.Bool("vyos"); vyos_ {
		if hosts, _ := opts.Bool("hosts"); hosts {
			vyosHosts(opts)
		} else if listGatewayRoutes, _ := opts.Bool("list-gateway-routes"); listGatewayRoutes {
			vyosListGatewayRoutes(opts)
		} else if updateSettings, _ := opts.Bool("update-settings"); updateSettings {
			vyosUpdateSettings(opts)
		} else if createConfig, _ := opts.Bool("create-config"); createConfig {
			vyosCreateConfig(opts)
		} else if createMigration, _ := opts.Bool("create-migration"); createMigration {
			vyosCreateMigration(opts)
		} else if compareConfig, _ := opts.Bool("compare-config"); compareConfig {
			vyosCompareConfig(opts)
		}
	} else if dns, _ := opts.Bool("dns"); dns {
		if plan, _ := opts.Bool("plan"); plan {
			dnsPlan(opts)
		} else if sync, _ := opts.Bool("sync"); sync {
			dnsSync(opts)
		}
	} else if logs_, _ := opts.Bool("logs"); logs_ {
		logs(opts)
	} else if certs, _ := opts.Bool("certs"); certs {
		if issue, _ := opts.Bool("issue"); issue {
			certsIssue(opts)
		}
	} else if switches_, _ := opts.Bool("switches"); switches_ {
		if status, _ := opts.Bool("status"); status {
			switchesStatus(opts)
		} else {
			switchesSend(opts)
		}
	} else if oauth, _ := opts.Bool("oauth"); oauth {
		if keygen, _ := opts.Bool("keygen"); keygen {
			oauthKeygen(opts)
		} else if promote, _ := opts.Bool("promote"); promote {
			oauthPromote(opts)
		}
	}
}

func initWarp(opts docopt.Opts) {
	state := getWarpState()

	if dockerNamespace, err := opts.String("--docker_namespace"); err == nil {
		if dockerNamespace == "" {
			state.warpSettings.DockerNamespace = nil
		} else {
			state.warpSettings.DockerNamespace = &dockerNamespace
		}
	}
	if dockerHubUsername, err := opts.String("--dockerhub_username"); err == nil {
		if dockerHubUsername == "" {
			state.warpSettings.DockerHubUsername = nil
		} else {
			state.warpSettings.DockerHubUsername = &dockerHubUsername
		}
	}
	if dockerHubToken, err := opts.String("--dockerhub_token"); err == nil {
		if dockerHubToken == "" {
			state.warpSettings.DockerHubToken = nil
		} else {
			state.warpSettings.DockerHubToken = &dockerHubToken
		}
	}
	if vaultHome, err := opts.String("--vault_home"); err == nil {
		if vaultHome == "" {
			state.warpSettings.VaultHome = nil
		} else {
			state.warpSettings.VaultHome = &vaultHome
		}
	}
	if configHome, err := opts.String("--config_home"); err == nil {
		if configHome == "" {
			state.warpSettings.ConfigHome = nil
		} else {
			state.warpSettings.ConfigHome = &configHome
		}
	}
	if siteHome, err := opts.String("--site_home"); err == nil {
		if siteHome == "" {
			state.warpSettings.SiteHome = nil
		} else {
			state.warpSettings.SiteHome = &siteHome
		}
	}

	setWarpState(state)
}

func stageVersion(opts docopt.Opts) {
	state := getWarpState()

	if local, _ := opts.Bool("local"); local {
		version := "local"
		state.versionSettings.StagedVersion = &version
		state.versionSettings.StagedVersionCode = nil
		setWarpState(state)

		Out.Printf("%s (local)\n", state.getVersion(false, false))
	} else {
		sync, _ := opts.Bool("sync")
		next, _ := opts.Bool("next")

		if sync || next {
			var err error

			gitStashCommand := exec.Command("git", "stash", "-u")
			gitStashCommand.Dir = state.warpVersionHome
			err = runAndLog(gitStashCommand)
			if err != nil {
				panic(err)
			}

			gitPullCommand := exec.Command("git", "pull")
			gitPullCommand.Dir = state.warpVersionHome
			err = runAndLog(gitPullCommand)
			if err != nil {
				panic(err)
			}
		}

		if next {
			state = getWarpState()

			var version string
			var versionCode int

			beta, _ := opts.Bool("beta")
			release, _ := opts.Bool("release")

			if state.versionSettings.StagedVersion == nil {
				now := time.Now()
				year, month, day := now.Date()
				version = fmt.Sprintf("%d.%d.%d", year, month, day)
				versionCode = newVersionCode()
			} else if *state.versionSettings.StagedVersion == "local" {
				panic("Local version detected after sync. Manually revert the version to the previously staged beta or release version.")
			} else {
				now := time.Now()
				year, month, day := now.Date()
				stagedSemver := semver.New(*state.versionSettings.StagedVersion)
				if fmt.Sprintf("%d.%d", stagedSemver.Major, stagedSemver.Minor) == fmt.Sprintf("%d.%d", year, month) {
					if stagedSemver.PreRelease == "beta" && release {
						// moving from beta to release keeps the same patch
						version = fmt.Sprintf("%d.%d.%d", year, month, stagedSemver.Patch)
						if state.versionSettings.StagedVersionCode == nil {
							versionCode = newVersionCode()
						} else {
							versionCode = *state.versionSettings.StagedVersionCode
						}
					} else {
						version = fmt.Sprintf("%d.%d.%d", year, month, day)
						if state.versionSettings.StagedVersionCode == nil {
							versionCode = newVersionCode()
						} else {
							versionCode = max(
								newVersionCode(),
								*state.versionSettings.StagedVersionCode+1,
							)
						}
					}
				} else {
					version = fmt.Sprintf("%d.%d.%d", year, month, day)
					if state.versionSettings.StagedVersionCode == nil {
						versionCode = newVersionCode()
					} else {
						versionCode = max(
							newVersionCode(),
							*state.versionSettings.StagedVersionCode+1,
						)
					}
				}
			}

			if beta {
				version = fmt.Sprintf("%s-beta", version)
			}

			state.versionSettings.StagedVersion = &version
			state.versionSettings.StagedVersionCode = &versionCode
			setWarpState(state)

			var err error

			gitAddCommand := exec.Command("git", "add", "version.json")
			gitAddCommand.Dir = state.warpVersionHome
			err = runAndLog(gitAddCommand)
			if err != nil {
				panic(err)
			}

			message, _ := opts.String("--message")
			gitCommitCommand := exec.Command("git", "commit", "-m", message)
			gitCommitCommand.Dir = state.warpVersionHome
			err = runAndLog(gitCommitCommand)
			if err != nil {
				panic(err)
			}

			gitPushCommand := exec.Command("git", "push")
			gitPushCommand.Dir = state.warpVersionHome
			err = runAndLog(gitPushCommand)
			if err != nil {
				panic(err)
			}
		}

		Out.Printf("%s\n", state.getVersion(false, false))
	}
}

func build(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	makefile, _ := opts.String("<Makefile>")
	absMakefile, _ := filepath.Abs(makefile)

	if info, err := os.Stat(absMakefile); errors.Is(err, os.ErrNotExist) || !info.Mode().IsRegular() {
		panic(fmt.Sprintf("Makefile does not exist (%s)", absMakefile))
	}

	makefileName := filepath.Base(absMakefile)
	makfileDirPath := filepath.Dir(absMakefile)
	// the dir name is the service name
	service := filepath.Base(makfileDirPath)

	if makefileName != "Makefile" {
		panic("Makefile must point to file named Makefile")
	}

	configRestart, err := buildConfigRestart(opts, service)
	if err != nil {
		panic(err)
	}

	state := getWarpState()
	version := state.getVersion(true, false)
	dockerVersion := convertVersionToDocker(version)

	envVars := map[string]string{
		"WARP_VAULT_HOME":       state.warpSettings.RequireVaultHome(),
		"WARP_CONFIG_HOME":      state.warpSettings.RequireConfigHome(),
		"WARP_SITE_HOME":        state.warpSettings.RequireSiteHome(),
		"WARP_VERSION":          version,
		"WARP_ENV":              env,
		"WARP_SERVICE":          service,
		"WARP_DOCKER_NAMESPACE": state.warpSettings.RequireDockerNamespace(),
		"WARP_DOCKER_IMAGE":     fmt.Sprintf("%s-%s", env, service),
		"WARP_DOCKER_VERSION":   dockerVersion,
		"WARP_CONFIG_RESTART":   configRestart,
	}

	buildEnv := []string{}
	for _, envPair := range os.Environ() {
		buildEnv = append(buildEnv, envPair)
	}
	for key, value := range envVars {
		buildEnv = append(buildEnv, fmt.Sprintf("%s=%s", key, value))
	}

	if err := runBuildPipeline(makfileDirPath, buildEnv); err != nil {
		panic(err)
	}

	announceBuild(env, service, version)
}

// buildConfigRestart reads --config_restart for `warpctl build`. It is the
// config-updater's contract with the run worker: "no" has the Makefile write
// config-updater.yml (restart: false) into the config version the image
// carries, so a running block takes the config at its next deploy instead of
// restarting for it, whatever its service version (holdConfigVersion in
// run.go).
// The default keeps what every config version has done: restart running
// services.
func buildConfigRestart(opts docopt.Opts, service string) (string, error) {
	configRestart := "yes"
	if value, err := opts.String("--config_restart"); err == nil {
		configRestart = value
	}
	switch configRestart {
	case "yes", "no":
	default:
		return "", fmt.Errorf("--config_restart must be yes or no, not %q", configRestart)
	}
	if configRestart == "no" && service != "config-updater" {
		return "", fmt.Errorf("--config_restart=no applies to config-updater only, not %s", service)
	}
	return configRestart, nil
}

func importImage(opts docopt.Opts) {
	env, _ := opts.String("<env>")
	sourceImageName, _ := opts.String("<image>")

	var serviceName string
	if name, err := opts.String("--service_name"); err == nil {
		serviceName = name
	} else {
		serviceNameRegex := regexp.MustCompile("^(.*)/([^:]+):(.*)$")
		if groups := serviceNameRegex.FindStringSubmatch(sourceImageName); groups != nil {
			serviceName = groups[2]
		}
	}

	state := getWarpState()
	dockerVersion := state.getVersion(true, true)

	targetImageName := fmt.Sprintf(
		"%s/%s-%s:%s",
		state.warpSettings.RequireDockerNamespace(),
		env,
		serviceName,
		dockerVersion,
	)

	Out.Printf("Importing %s to %s\n", sourceImageName, targetImageName)

	cmd := docker("buildx", "imagetools", "create", "-t", targetImageName, sourceImageName)
	if err := runAndLog(cmd); err != nil {
		panic(err)
	}
}

var deployPollBlockStatusUntil = pollLbBlockStatusUntil
var deployPollServiceStatusUntil = pollLbServiceStatusUntil
var deploySampleBlockCurrentVersions = sampleBlockCurrentVersions

func deploy(opts docopt.Opts) {
	env, _ := opts.String("<env>")
	service, _ := opts.String("<service>")
	onlyOlder, _ := opts.Bool("--only-older")
	initializeUnset, _ := opts.Bool("--initialize-unset")
	setLatest, _ := opts.Bool("--set-latest")
	preflight, _ := opts.Bool("--preflight")
	allowMissingImage, _ := opts.Bool("--allow-missing-image")
	if allowMissingImage && !preflight {
		panic("--allow-missing-image requires --preflight.")
	}
	if initializeUnset && setLatest {
		panic("--initialize-unset cannot be combined with --set-latest.")
	}

	state := getWarpState()

	dc, err := dynamo.NewClient()
	if err != nil {
		panic(err)
	}

	var deployVersion string

	if version, err := opts.String("<version>"); err == nil {
		deployVersion = convertVersionFromDocker(version)
	} else {
		dockerHubClient := NewDockerHubClient(state)
		versionMeta, err := dockerHubClient.getVersionMeta(env, service)
		if err != nil {
			panic(err)
		}
		versions := versionMeta.versions
		semverSortWithBuild(versions)

		versionStrs := []string{}
		for _, version := range versions {
			versionStrs = append(versionStrs, version.String())
		}
		Err.Printf("All versions: %s\n", strings.Join(versionStrs, ", "))

		filteredVersions := []semver.Version{}

		if latestLocal, _ := opts.Bool("latest-local"); latestLocal {
			// keep only versions with pre release of this hostname
			hostname, err := os.Hostname()
			if err != nil {
				panic(err)
			}
			for _, version := range versions {
				if string(version.PreRelease) == hostname {
					filteredVersions = append(filteredVersions, version)
				}
			}
		} else if latestBeta, _ := opts.Bool("latest-beta"); latestBeta {
			// keep only versions with pre release of beta
			for _, version := range versions {
				if version.PreRelease == "beta" {
					filteredVersions = append(filteredVersions, version)
				}
			}
		} else if latest, _ := opts.Bool("latest"); latest {
			// keep only versions with no pre release
			for _, version := range versions {
				if version.PreRelease == "" {
					filteredVersions = append(filteredVersions, version)
				}
			}
		} else {
			panic("Unknown filter.")
		}

		if len(filteredVersions) == 0 {
			panic("No matching versions.")
		}

		filteredVersionStrs := []string{}
		for _, version := range filteredVersions {
			filteredVersionStrs = append(filteredVersionStrs, version.String())
		}
		Err.Printf("Filtered versions: %s\n", strings.Join(filteredVersionStrs, ", "))

		deployVersion = filteredVersions[len(filteredVersions)-1].String()
	}

	timeout := 120 * time.Second
	if timeoutStr, err := opts.String("--timeout"); err == nil {
		timeout, err = time.ParseDuration(timeoutStr)
		if err != nil {
			panic("Bad timeout.")
		}
	}

	Err.Printf("Selected version %s\n", deployVersion)

	orderedBlocks, transparent := getBlocksSummary(env, service)
	slices.Sort(orderedBlocks)

	deployBlocks := []string{}

	if blocklist := opts["<blocks>"].([]string); 0 < len(blocklist) {
		blockmap := map[string]bool{}
		for _, block := range blocklist {
			blockmap[block] = true
		}
		for _, block := range orderedBlocks {
			if _, ok := blockmap[block]; ok {
				deployBlocks = append(deployBlocks, block)
			}
		}
	} else if percent, err := opts.Int("--percent"); err == nil {
		if percent < 0 || 100 < percent {
			panic("Percent must be between 0 and 100.")
		}
		blockCount := int(math.Ceil(float64(len(orderedBlocks)) * float64(percent) / 100.0))
		deployBlocks = append(deployBlocks, orderedBlocks[:blockCount]...)
	}

	if len(deployBlocks) == 0 {
		panic("No matching blocks.")
	}
	// The dry run and real deployment share selector/readiness checks. Neither
	// an HTTP 404 nor an eventually consistent read proves a bootstrap is safe.
	if !initializeUnset || preflight {
		versions, err := verifyDeploymentSelectors(context.Background(), dc, env, service, deployBlocks, initializeUnset)
		if err != nil {
			panic(err)
		}
		if allowMissingImage {
			for _, current := range versions {
				image := fmt.Sprintf("%s/%s-%s:%s", state.warpSettings.RequireDockerNamespace(), env, service, convertVersionToDocker(current))
				cmd := docker("buildx", "imagetools", "inspect", image)
				cmd.Dir = state.warpVersionHome
				if err := runAndLog(cmd); err != nil {
					panic(fmt.Errorf("cannot read current deployment image during preflight: %w", err))
				}
			}
		}
	}

	initializeBlocks := map[string]bool{}
	if initializeUnset {
		deployBlocks, initializeBlocks, err = prepareInitializedDeployment(
			context.Background(), dc, env, service, deployVersion, deployBlocks, onlyOlder, deploySampleBlockCurrentVersions,
		)
		if err != nil {
			panic(fmt.Errorf("cannot plan deployment with --initialize-unset: %w", err))
		}
	} else if onlyOlder {
		blockCurrentVersions, err := deploySampleBlockCurrentVersions(env, service, deployBlocks...)
		if err == nil {
			deployBlocks, err = filterOlderDeployBlocks(deployVersion, deployBlocks, blockCurrentVersions)
		}
		if err != nil {
			panic(fmt.Errorf("--only-older cannot verify running versions: %w", err))
		}
	}
	if len(deployBlocks) == 0 {
		Err.Printf("No blocks need deployment to %s.", deployVersion)
		return
	}

	imageName := fmt.Sprintf("%s/%s-%s", state.warpSettings.RequireDockerNamespace(), env, service)
	sourceImageName := fmt.Sprintf("%s:%s", imageName, convertVersionToDocker(deployVersion))
	if !allowMissingImage {
		// Prove the versioned image exists before any selector can start it.
		// The worker pulls this immutable version, not a <block>-latest tag.
		cmd := docker("buildx", "imagetools", "inspect", sourceImageName)
		cmd.Dir = state.warpVersionHome
		if err := runAndLog(cmd); err != nil {
			panic(fmt.Errorf("cannot verify versioned deployment image: %w", err))
		}
	}
	if preflight {
		if allowMissingImage {
			Out.Printf("Preflight passed for %s/%s; future image %s is expected to be built later and was not checked. No mutations performed.", env, service, sourceImageName)
		} else {
			Out.Printf("Preflight passed for %s/%s, including versioned image %s. No mutations performed.", env, service, sourceImageName)
		}
		return
	}

	announceDeployStarted(env, service, deployBlocks, deployVersion)

	for _, block := range deployBlocks {
		if initializeBlocks[block] {
			if err := dc.InitializeVersion(context.Background(), env, service, block, deployVersion); err != nil {
				panic(err)
			}
			Err.Printf("Initialized %s block %s to %s through its deployment selector; latest tag unchanged.", service, block, deployVersion)
			continue
		}
		// remove tag <block>-latest from current image
		// tag target image with <block>-latest
		deployImageName := fmt.Sprintf(
			"%s:%s-latest",
			imageName,
			block,
		)

		cmd := docker("buildx", "imagetools", "create", "-t", deployImageName, sourceImageName)
		cmd.Dir = state.warpVersionHome
		if err := runAndLog(cmd); err != nil {
			panic(err)
		}

		err = dc.UpdateVersion(context.Background(), env, service, block, deployVersion)
		if err != nil {
			panic(err)
		}

		Err.Printf("Deployed %s -> %s\n", sourceImageName, deployImageName)
	}
	if setLatest {
		imageName := fmt.Sprintf(
			"%s/%s-%s",
			state.warpSettings.RequireDockerNamespace(),
			env,
			service,
		)

		sourceImageName := fmt.Sprintf(
			"%s:%s",
			imageName,
			convertVersionToDocker(deployVersion),
		)
		deployImageName := fmt.Sprintf(
			"%s:latest",
			imageName,
		)

		cmd := docker("buildx", "imagetools", "create", "-t", deployImageName, sourceImageName)
		cmd.Dir = state.warpVersionHome
		if err := runAndLog(cmd); err != nil {
			panic(err)
		}

		Err.Printf("Deployed %s -> %s\n", sourceImageName, deployImageName)
	}

	// the /status routes are only exposed via the load balancer internal routes
	// it's not possible to reach the status routes via the external hostname
	// the /status routes will not have consistent ports for transparent lbs

	if timeout == 0 {
		Out.Printf("Version promoted; skipping convergence polling because --timeout is 0.")
	} else if !transparent {
		// poll the load balancer for the specific blocks until the versions stabilize
		Out.Printf("Block status:")
		deployPollBlockStatusUntil(env, service, deployBlocks, deployVersion, timeout)

		if reflect.DeepEqual(orderedBlocks, deployBlocks) {
			// poll the load balancer for all blocks until the version stabilizes
			Out.Printf("Service status:")
			deployPollServiceStatusUntil(env, service, deployVersion, timeout)
		}
	} else {
		Out.Printf("Will not poll status because service is transparent.")
	}

	announceDeployEnded(env, service, deployBlocks, deployVersion)
}

func deployLocal(opts docopt.Opts) {
	opts["latest-local"] = true
	deploy(opts)
}

func deployBeta(opts docopt.Opts) {
	opts["latest-beta"] = true
	deploy(opts)
}

func deployRelease(opts docopt.Opts) {
	opts["latest"] = true
	deploy(opts)
}

func lsVersion(opts docopt.Opts) {
	build, _ := opts.Bool("-b")
	docker, _ := opts.Bool("-d")
	state := getWarpState()
	version := state.getVersion(build, docker)
	Out.Printf("%s\n", version)
}

func lsVersionCode(opts docopt.Opts) {
	state := getWarpState()
	versionCode := state.getVersionCode()
	Out.Printf("%d\n", versionCode)
}

func lsServices(opts docopt.Opts) {
	filterEnv, filterEnvErr := opts.String("<env>")
	includeEnv := func(env string) bool {
		return filterEnvErr != nil || filterEnv == env
	}

	state := getWarpState()
	dockerHubClient := NewDockerHubClient(state)

	serviceMeta, err := dockerHubClient.getServiceMeta()
	if err != nil {
		panic(err)
	}

	sort.Strings(serviceMeta.envs)
	sort.Strings(serviceMeta.services)

	for _, env := range serviceMeta.envs {
		if !includeEnv(env) {
			continue
		}
		for _, service := range serviceMeta.services {
			blocks := getBlocks(env, service)

			if versionMeta, ok := serviceMeta.envVersionMetas[env][service]; ok {
				var versionsSummary string
				if len(versionMeta.latestBlocks) == 0 {
					versionsSummary = "no deployed blocks"
				} else {
					count := 0
					versionCounts := map[semver.Version]int{}
					for _, version := range versionMeta.latestBlocks {
						count += 1
						versionCounts[version] += 1
					}
					versions := maps.Keys(versionCounts)
					semverSortWithBuild(versions)
					histoParts := []string{}
					for _, version := range versions {
						versionCount := versionCounts[version]
						histoPart := fmt.Sprintf("%.1f %s", float64(100*versionCount)/float64(count), version.String())
						histoParts = append(histoParts, histoPart)
					}

					blockParts := []string{}
					for _, block := range blocks {
						if version, ok := versionMeta.latestBlocks[block]; ok {
							blockPart := fmt.Sprintf("%s=%s", block, version.String())
							blockParts = append(blockParts, blockPart)
						}
					}

					versionsSummary = fmt.Sprintf(
						"%s: %s",
						strings.Join(histoParts, " "),
						strings.Join(blockParts, " "),
					)
				}

				Out.Printf("%s-%s (%s)\n", env, service, versionsSummary)
			}
		}
	}
}

// The services the env's services.yml runs, its current version's, one a line in
// name order, read through warp's own loader. The release's tooling reads the dns
// signers' names here, dnssigner-<host> (sidecar DESIGN §19.11; QD-1458), since only
// the vault knows the edge hosts; `ls services` reads the docker repo instead.
func lsConfigServices(opts docopt.Opts) {
	env, _ := opts.String("<env>")
	for _, service := range configServiceNames(getServicesConfig(env)) {
		Out.Printf("%s\n", service)
	}
}

// The current version's services in name order.
func configServiceNames(servicesConfig *services.ServicesConfig) []string {
	names := maps.Keys(servicesConfig.Versions[0].Services)
	sort.Strings(names)
	return names
}

// `service run`'s --mount_run, no by default: yes only for a service that may mount
// the run directory (services.MayMountRun), as the loader holds every unit's source.
func parseRunMountMode(service string, opts docopt.Opts) (string, error) {
	mode, err := opts.String("--mount_run")
	if err != nil {
		return MOUNT_MODE_NO, nil
	}
	switch mode {
	case MOUNT_MODE_NO:
		return mode, nil
	case MOUNT_MODE_YES:
		if !services.MayMountRun(service) {
			return "", fmt.Errorf("service %q cannot mount the run directory; only %s and the dns signers may", service, services.ConnectService)
		}
		return mode, nil
	}
	return "", fmt.Errorf("Run mount mode must be one of: %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO)
}

func lsServiceBlocks(opts docopt.Opts) {
	filterEnv, filterEnvErr := opts.String("<env>")
	includeEnv := func(env string) bool {
		return filterEnvErr != nil || filterEnv == env
	}

	filterService, filterServiceErr := opts.String("<service>")
	includeService := func(service string) bool {
		return filterServiceErr != nil || filterService == service
	}

	state := getWarpState()
	dockerHubClient := NewDockerHubClient(state)

	serviceMeta, err := dockerHubClient.getServiceMeta()
	if err != nil {
		panic(err)
	}

	sort.Strings(serviceMeta.envs)
	sort.Strings(serviceMeta.services)
	sort.Strings(serviceMeta.blocks)

	for _, env := range serviceMeta.envs {
		if !includeEnv(env) {
			continue
		}
		for _, service := range serviceMeta.services {
			if !includeService(service) {
				continue
			}
			if versionMeta, ok := serviceMeta.envVersionMetas[env][service]; ok {
				for _, block := range serviceMeta.blocks {
					if blockVersion, ok := versionMeta.latestBlocks[block]; ok {
						Out.Printf("%s-%s %s %s\n", env, service, block, blockVersion.String())
					}
				}
			}
		}
	}
}

func lsVersions(opts docopt.Opts) {
	ctx := context.Background()

	env, _ := opts.String("<env>")

	filterService, filterServiceErr := opts.String("<service>")
	includeService := func(service string) bool {
		return filterServiceErr != nil || filterService == service
	}

	state := getWarpState()

	if repo, _ := opts.Bool("--repo"); repo {
		dockerHubClient := NewDockerHubClient(state)

		serviceMeta, err := dockerHubClient.getServiceMeta()
		if err != nil {
			panic(err)
		}

		sort.Strings(serviceMeta.envs)
		sort.Strings(serviceMeta.services)

		for _, service := range serviceMeta.services {
			if !includeService(service) {
				continue
			}
			if versionMeta, ok := serviceMeta.envVersionMetas[env][service]; ok {
				// summarize per base (MAJOR, MINOR, R) in MAJOR.MINOR.[p-P,p,p-P]-R+COUNT range format

				semverSortWithBuild(versionMeta.versions)

				baseVersionsMap := map[semver.Version][]semver.Version{}
				for _, version := range versionMeta.versions {
					baseVersion := semver.New(fmt.Sprintf("%d.%d.0-%s", version.Major, version.Minor, version.PreRelease))
					baseVersionsMap[*baseVersion] = append(baseVersionsMap[*baseVersion], version)
				}
				baseVersions := maps.Keys(baseVersionsMap)
				semverSortWithBuild(baseVersions)
				for _, baseVersion := range baseVersions {
					versions := baseVersionsMap[baseVersion]
					semverSortWithBuild(versions)
					patchParts := []string{}
					for i := 0; i < len(versions); {
						j := i + 1
						for ; j < len(versions) && (
						// multiple builds with the same patch
						versions[j-1].Patch == versions[j].Patch ||
							versions[j-1].Patch+1 == versions[j].Patch); j += 1 {
						}
						var patchPart string
						if versions[i].Patch == versions[j-1].Patch {
							// single
							patchPart = fmt.Sprintf("%d", versions[i].Patch)
						} else {
							// range
							patchPart = fmt.Sprintf("%d-%d", versions[i].Patch, versions[j-1].Patch)
						}
						patchParts = append(patchParts, patchPart)
						i = j
					}

					if baseVersion.PreRelease == "" {
						Out.Printf(
							"%s-%s %d.%d.[%s]+%d\n",
							env,
							service,
							baseVersion.Major,
							baseVersion.Minor,
							strings.Join(patchParts, ","),
							len(versions),
						)
					} else {
						Out.Printf(
							"%s-%s %d.%d.[%s]-%s+%d\n",
							env,
							service,
							baseVersion.Major,
							baseVersion.Minor,
							strings.Join(patchParts, ","),
							baseVersion.PreRelease,
							len(versions),
						)
					}
				}
			}
		}

	} else if sample, _ := opts.Bool("--sample"); sample {
		blocklist, _ := opts["<blocks>"].([]string)

		includeBlock := func(block string) bool {
			return len(blocklist) == 0 || slices.Contains(blocklist, block)
		}

		blockInfos := getBlockInfos(env)
		orderedServices := maps.Keys(blockInfos)
		slices.Sort(orderedServices)
		for _, service := range orderedServices {
			if includeService(service) {
				Out.Printf("[%s]\n", service)
				if service == "lb" {
					pollLbServiceStatusUntil(env, "lb", "", 0)
				} else {
					orderedBlocks := maps.Keys(blockInfos[service])
					slices.Sort(orderedBlocks)
					if err := sampleListedBlockVersions(
						env,
						service,
						orderedBlocks,
						includeBlock,
						pollLbBlockStatusUntil,
					); err != nil {
						Out.Printf("Status sampling unavailable: %v\n", err)
					}
				}
			}
		}
	} else {
		dynamoClient, err := dynamo.NewClient()
		if err != nil {
			panic(err)
		}

		blocklist, _ := opts["<blocks>"].([]string)

		includeBlock := func(block string) bool {
			return len(blocklist) == 0 || slices.Contains(blocklist, block)
		}

		blockInfos := getBlockInfos(env)
		orderedServices := maps.Keys(blockInfos)
		slices.Sort(orderedServices)
		for _, service := range orderedServices {
			if includeService(service) {
				Out.Printf("[%s]\n", service)
				orderedBlocks := maps.Keys(blockInfos[service])
				slices.Sort(orderedBlocks)
				for _, block := range orderedBlocks {
					if includeBlock(block) {
						latestVersion, err := dynamoClient.GetLatestVersion(ctx, env, service, block)
						if err != nil {
							panic(err)
						}
						Out.Printf("[%s][%s] %s\n", service, block, latestVersion)
					}
				}
			}
		}
	}
}

func lbLsBlocks(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	blockInfos := getBlockInfos(env)

	blocks := maps.Keys(blockInfos["lb"])
	sort.Strings(blocks)
	for _, block := range blocks {
		Out.Printf("%s\n", block)
	}
}

func lbLsHosts(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	envAliases := []string{}
	if envAlias, err := opts.String("--envalias"); err == nil {
		envAliases = append(envAliases, envAlias)
	}

	servicesConfig := getServicesConfig(env)

	services := maps.Keys(servicesConfig.Versions[0].Services)
	sort.Strings(services)
	for _, service := range services {
		Out.Printf("%s-%s.%s\n", env, service, servicesConfig.Domain)
		for _, envAlias := range envAliases {
			Out.Printf("%s-%s.%s\n", envAlias, service, servicesConfig.Domain)
		}
	}
}

func lbCreateConfig(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	envAliases := []string{}
	if envAlias, err := opts.String("--envalias"); err == nil {
		envAliases = append(envAliases, envAlias)
	}

	var includeBlocks []string
	if block, err := opts.String("<block>"); err == nil {
		includeBlocks = append(includeBlocks, block)
	} else {
		includeBlocks = []string{}
	}

	var outDir string
	if path, err := opts.String("--out"); err == nil {
		outDir = path
	} else {
		outDir = ""
	}

	nginxConfig, err := NewNginxConfig(env, envAliases)
	if err != nil {
		panic(err)
	}
	if !lbCreateConfigSkipsTlsChainCheck {
		if err := nginxConfig.CheckTlsChains(); err != nil {
			panic(err)
		}
	}
	blockConfigs := nginxConfig.Generate()

	out := func(block string, config string) {
		if outDir == "" {
			Out.Println(templateString(`
            # block: {{.block}}

            {{.config}}

            `, map[string]any{
				"block":  block,
				"config": config,
			}))
		} else {
			// write to file
			// <dir>/<block>.conf
			unitFileName := fmt.Sprintf("%s.conf", block)
			err := os.WriteFile(
				filepath.Join(outDir, unitFileName),
				[]byte(config),
				0644,
			)
			if err != nil {
				panic(err)
			}
		}
	}

	includesBlock := func(block string) bool {
		if len(includeBlocks) == 0 {
			return true
		}
		return slices.Contains(includeBlocks, block)
	}

	for block, config := range blockConfigs {
		if !includesBlock(block) {
			continue
		}
		out(block, config)
	}
}

func serviceRun(opts docopt.Opts) {
	// note the options are usually generated by `serviceCreateUnit` which parses the service spec

	env, _ := opts.String("<env>")
	service, _ := opts.String("<service>")
	block, _ := opts.String("<block>")

	Err.Printf("Got %s, %s, %s\n", env, service, block)

	var portBlocks *PortBlocks
	if portBlocksStr, err := opts.String("--portblocks"); err == nil {
		portBlocks = parsePortBlocks(portBlocksStr)
	} else {
		// no service ports
		portBlocks = &PortBlocks{
			externalsToInternals: map[int][]int{},
			externalsToService:   map[int]int{},
		}
	}
	forwardPorts := newForwardPorts()
	if forwardPortsStr, err := opts.String("--forwardports"); err == nil {
		forwardPorts = parseForwardPorts(forwardPortsStr)
	}
	privateServicePorts := map[int]bool{}
	if privatePortsStr, err := opts.String("--privateports"); err == nil {
		privateServicePorts = parsePrivatePorts(privatePortsStr)
	}
	externalUdpPorts := map[int]bool{}
	if externalUdpPortsStr, err := opts.String("--externaludpports"); err == nil {
		externalUdpPorts = parsePortSet("external udp", externalUdpPortsStr)
	}
	reservedUdpPorts := map[int]bool{}
	if reservedUdpPortsStr, err := opts.String("--reservedudpports"); err == nil {
		reservedUdpPorts = parsePortSet("reserved udp", reservedUdpPortsStr)
	}
	externalTcpPorts := map[int]bool{}
	if externalTcpPortsStr, err := opts.String("--externaltcpports"); err == nil {
		externalTcpPorts = parsePortSet("external tcp", externalTcpPortsStr)
	}
	reservedTcpPorts := map[int]bool{}
	if reservedTcpPortsStr, err := opts.String("--reservedtcpports"); err == nil {
		reservedTcpPorts = parsePortSet("reserved tcp", reservedTcpPortsStr)
	}

	servicesDockerNetStr, _ := opts.String("--services_dockernet")
	servicesDockerNetwork := parseDockerNetwork(servicesDockerNetStr)

	var routingTable *RoutingTable
	var dockerNetwork *DockerNetwork
	var transparent bool

	if routingTableStr, err := opts.String("--rttable"); err == nil {
		routingTable = parseRoutingTable(routingTableStr)

		dockerNetStr, err := opts.String("--dockernet")
		if err != nil {
			panic(err)
		}
		dockerNetwork = parseDockerNetwork(dockerNetStr)

		transparentStr, err := opts.String("--transparent")
		if err != nil {
			panic(err)
		}
		transparent, err = strconv.ParseBool(transparentStr)
		if err != nil {
			panic(err)
		}
	}

	var fwMark int
	if fwMarkStr, err := opts.String("--fwmark"); err == nil {
		fwMark, err = strconv.Atoi(fwMarkStr)
		if err != nil {
			panic(err)
		}
	}

	if 0 < len(externalUdpPorts) && routingTable == nil {
		panic(errors.New("External udp ports require a routed interface (--rttable)."))
	}
	if 0 < len(externalTcpPorts) && routingTable == nil {
		panic(errors.New("External tcp ports require a routed interface (--rttable)."))
	}

	lbAlt, lbAltHost, lbAltInterfaces, lbAltBlocks, lbAltPortHashSources := parseLbAltWorkerFlags(opts, service, routingTable, getNetworkInterfaces)
	lbAltDnsTcp := parseLbAltWorkerDnsTcpFlag(opts, lbAlt)

	domain, _ := opts.String("--domain")

	var memoryLimit ByteCount
	if memoryLimitStr, err := opts.String("--memory-limit"); err == nil {
		memoryLimit, err = ParseByteCount(memoryLimitStr)
		if err != nil {
			panic(err)
		}
	}

	var coreLimit int
	if coreLimitStr, err := opts.String("--core-limit"); err == nil {
		coreLimit, err = strconv.Atoi(coreLimitStr)
		if err != nil {
			panic(err)
		}
	}

	limitExcludeSubnets, _ := opts.String("--limit-exclude-subnets")

	var vaultMountMode string
	var configMountMode string
	var siteMountMode string

	if mode, err := opts.String("--mount_vault"); err == nil {
		switch mode {
		case MOUNT_MODE_YES, MOUNT_MODE_NO:
			vaultMountMode = mode
		default:
			panic(errors.New(fmt.Sprintf("Vault mount mode must be one of: %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO)))
		}
	} else {
		vaultMountMode = MOUNT_MODE_YES
	}

	if mode, err := opts.String("--mount_config"); err == nil {
		switch mode {
		case MOUNT_MODE_YES, MOUNT_MODE_NO, MOUNT_MODE_ROOT:
			configMountMode = mode
		default:
			panic(errors.New(fmt.Sprintf("Config mount mode must be one of: %s, %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO, MOUNT_MODE_ROOT)))
		}
	} else {
		configMountMode = MOUNT_MODE_YES
	}

	if mode, err := opts.String("--mount_site"); err == nil {
		switch mode {
		case MOUNT_MODE_YES, MOUNT_MODE_NO:
			siteMountMode = mode
		default:
			panic(errors.New(fmt.Sprintf("Site mount mode must be one of: %s, %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO, MOUNT_MODE_ROOT)))
		}
	} else {
		siteMountMode = MOUNT_MODE_YES
	}

	var dockerMountMode string
	if mode, err := opts.String("--mount_docker"); err == nil {
		switch mode {
		case MOUNT_MODE_NO:
			dockerMountMode = mode
		default:
			panic(fmt.Errorf("Docker mount mode must be %s", MOUNT_MODE_NO))
		}
	} else {
		dockerMountMode = MOUNT_MODE_NO
	}

	capNetAdminStr, _ := opts.String("--cap_net_admin")
	if capNetAdminStr != "" && capNetAdminStr != "yes" && capNetAdminStr != "no" {
		panic(errors.New("cap_net_admin must be one of: yes, no"))
	}
	capNetAdmin := capNetAdminStr == "yes"
	containerUser, _ := opts.String("--user")
	secretFiles := []string{}
	if values, ok := opts["--secret-file"]; ok && values != nil {
		secretFiles = values.([]string)
	}

	var dataMountMode string
	if mode, err := opts.String("--mount_data"); err == nil {
		switch mode {
		case MOUNT_MODE_YES, MOUNT_MODE_NO:
			dataMountMode = mode
		default:
			panic(errors.New(fmt.Sprintf("Data mount mode must be one of: %s, %s", MOUNT_MODE_YES, MOUNT_MODE_NO)))
		}
	} else {
		dataMountMode = MOUNT_MODE_NO
	}

	// W12's run directory, the dns signer's socket: the signers and connect alone
	runMountMode, err := parseRunMountMode(service, opts)
	if err != nil {
		panic(err)
	}

	var statusMode string

	if mode, err := opts.String("--status"); err == nil {
		switch mode {
		case STATUS_MODE_STANDARD, STATUS_MODE_NO:
			statusMode = mode
		default:
			panic(errors.New(fmt.Sprintf("Status mode must be one of: %s, %s", STATUS_MODE_STANDARD, STATUS_MODE_NO)))
		}
	} else {
		statusMode = STATUS_MODE_STANDARD
	}

	var statusPrefix string
	if prefix, err := opts.String("--status-prefix"); err == nil {
		statusPrefix = prefix
	} else {
		statusPrefix = ""
	}

	hostNetworkingStr, _ := opts.String("--host_networking")
	hostNetworking := (hostNetworkingStr == "yes")

	envVars := map[string]string{}
	if pairs, ok := opts["--envvar"]; ok {
		for _, pair := range pairs.([]string) {
			parts := strings.SplitN(pair, ":", 2)
			if 2 != len(parts) {
				panic(fmt.Sprintf("Invalid envvar format. Must be key:value. (%s)", pair))
			}
			envVars[parts[0]] = parts[1]
		}
	}

	runArgs := []string{}
	if args, ok := opts["--arg"]; ok {
		runArgs = args.([]string)
	}

	state := getWarpState()

	// set home to the vault
	os.Setenv("HOME", state.warpSettings.RequireVaultHome())

	dc, err := dynamo.NewClient()
	if err != nil {
		panic(err)
	}

	// the run loop lists its block's containers through the engine
	// (docker_engine.go), with docker ps when the engine is not reachable
	engine, err := newDockerEngine()
	if err != nil {
		Err.Printf("Run loop lists containers with docker ps: %s\n", err)
	}

	// FIXME add ctx
	runWorker := &RunWorker{
		warpState:             state,
		dynamoClient:          dc,
		env:                   env,
		service:               service,
		block:                 block,
		portBlocks:            portBlocks,
		forwardPorts:          forwardPorts,
		privateServicePorts:   privateServicePorts,
		externalUdpPorts:      externalUdpPorts,
		reservedUdpPorts:      reservedUdpPorts,
		externalTcpPorts:      externalTcpPorts,
		reservedTcpPorts:      reservedTcpPorts,
		servicesDockerNetwork: servicesDockerNetwork,
		routingTable:          routingTable,
		dockerNetwork:         dockerNetwork,
		transparent:           transparent,
		fwMark:                fwMark,
		domain:                domain,
		runArgs:               runArgs,
		memoryLimit:           memoryLimit,
		coreLimit:             coreLimit,
		limitExcludeSubnets:   limitExcludeSubnets,
		vaultMountMode:        vaultMountMode,
		configMountMode:       configMountMode,
		siteMountMode:         siteMountMode,
		dockerMountMode:       dockerMountMode,
		dataMountMode:         dataMountMode,
		runMountMode:          runMountMode,
		capNetAdmin:           capNetAdmin,
		containerUser:         containerUser,
		secretFiles:           secretFiles,
		statusMode:            statusMode,
		statusPrefix:          statusPrefix,
		hostNetworking:        hostNetworking,
		staggerHostDrain:      os.Getenv("WARPCTL_STAGGER_HOST_DRAIN") != "0",
		envVars:               envVars,
		lbAlt:                 lbAlt,
		lbAltHost:             lbAltHost,
		lbAltInterfaces:       lbAltInterfaces,
		lbAltBlocks:           lbAltBlocks,
		lbAltPortHashSources:  lbAltPortHashSources,
		lbAltDnsTcp:           lbAltDnsTcp,
		lbAltSettings:         defaultLbAltWorkerSettings(),
		lbAltOps:              defaultLbAltWorkerOps(),
		pollSettings:          defaultRunPollSettings(),
		dockerEngine:          engine,
		switchesHost:          newSwitchesHost(state.warpSettings, env, configMountMode, dc),
	}
	runWorker.Run()
}

func dockerNetworks(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	hostNetworkCommands := getDockerNetworkCommands(env)

	for host, networkCommands := range hostNetworkCommands {
		Out.Printf("%s\n", host)
		for _, networkCommand := range networkCommands {
			Out.Printf("    %s\n", strings.Join(networkCommand, " "))
		}
	}
}

func routingTables(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	servicesConfig := getServicesConfig(env)

	Out.Printf("# /etc/iproute2/rt_tables\n")
	tableNumbers, err := expandAnyPorts(servicesConfig.Versions[0].RoutingTables)
	if err != nil {
		panic(err)
	}
	for _, tableNumber := range tableNumbers {
		Out.Printf("%d    warp%d\n", tableNumber, tableNumber)
	}
}

func createUnits(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	var includeServices []string
	if service, err := opts.String("<service>"); err == nil {
		includeServices = []string{service}
	} else {
		includeServices = []string{}
	}

	var includeBlocks []string
	if block, err := opts.String("<block>"); err == nil {
		includeBlocks = []string{block}
	} else {
		includeBlocks = []string{}
	}

	var targetWarpHome string
	if path, err := opts.String("--target_warp_home"); err == nil {
		targetWarpHome = path
	} else {
		targetWarpHome = fmt.Sprintf("/srv/warp/%s", env)
	}

	var targetWarpctl string
	if path, err := opts.String("--target_warpctl"); err == nil {
		targetWarpctl = path
	} else {
		targetWarpctl = "/usr/local/sbin/warpctl"
	}

	hostNetworkingStr, _ := opts.String("--host_networking")
	hostNetworking := (hostNetworkingStr == "yes")

	var outDir string
	if path, err := opts.String("--out"); err == nil {
		outDir = path
	} else {
		outDir = ""
	}

	systemdUnits := NewSystemdUnits(
		env,
		targetWarpHome,
		targetWarpctl,
		hostNetworking,
	)
	hostsServicesUnits := systemdUnits.Generate()

	out := func(host string, service string, block string, units *Units) {
		if outDir == "" {
			Out.Println(templateString(`
            # host: {{.host}}
            # service: {{.service}}
            # block: {{.block}}

            {{.unit}}

            `, map[string]any{
				"host":    host,
				"service": service,
				"block":   block,
				"unit":    units.serviceUnit,
			}))
		} else {
			// write to file
			// <dir>/<host>/warp-<env>-<service>-<shortBlock>.service
			hostDir := filepath.Join(outDir, host)
			os.MkdirAll(hostDir, 0755)
			unitFileName := fmt.Sprintf("warp-%s-%s-%s.service", env, service, units.shortBlock)
			err := os.WriteFile(
				filepath.Join(hostDir, unitFileName),
				[]byte(units.serviceUnit),
				0644,
			)
			if err != nil {
				panic(err)
			}
		}

		// FIXME drain unit
	}

	includesService := func(service string) bool {
		if len(includeServices) == 0 {
			return true
		}
		return slices.Contains(includeServices, service)
	}

	includesBlock := func(block string) bool {
		if len(includeBlocks) == 0 {
			return true
		}
		return slices.Contains(includeBlocks, block)
	}

	for host, servicesUnits := range hostsServicesUnits {
		for service, serviceUnits := range servicesUnits {
			if !includesService(service) {
				continue
			}
			for block, units := range serviceUnits {
				if !includesBlock(block) {
					continue
				}
				out(host, service, block, units)
			}
		}
	}
}

// Both log sources can follow the stream after an ordinary search.
type logTailClient interface {
	LiveTail(ctx context.Context, env string, service string, blocks []string, query string) error
}

// sinceLayouts are the absolute --since forms, tried in order. Layouts
// without a zone are read in the display location, so a timestamp copied out
// of the log output pastes back unchanged. timeOnly layouts take today's date
// in that location.
var sinceLayouts = []struct {
	layout   string
	zoned    bool
	timeOnly bool
}{
	{layout: "2006-01-02T15:04:05.999999999Z07:00", zoned: true},
	{layout: "2006-01-02 15:04:05.999999999Z07:00", zoned: true},
	{layout: "2006-01-02T15:04:05.999999999"},
	{layout: "2006-01-02 15:04:05.999999999"},
	{layout: "2006-01-02T15:04"},
	{layout: "2006-01-02 15:04"},
	{layout: "2006-01-02"},
	{layout: "15:04:05.999999999", timeOnly: true},
	{layout: "15:04", timeOnly: true},
}

// parseSince resolves --since to an absolute start time, either a lookback
// duration or a start timestamp. See sinceLayouts for how a timestamp picks
// up its zone.
func parseSince(sinceStr string, location *time.Location, now time.Time) (time.Time, error) {
	if duration, err := time.ParseDuration(sinceStr); err == nil {
		// a lookback is a magnitude: -5m and 5m both mean 5 minutes ago
		if duration < 0 {
			duration = -duration
		}
		return now.Add(-duration), nil
	}

	for _, sinceLayout := range sinceLayouts {
		if sinceLayout.zoned {
			if start, err := time.Parse(sinceLayout.layout, sinceStr); err == nil {
				return start, nil
			}
			continue
		}
		start, err := time.ParseInLocation(sinceLayout.layout, sinceStr, location)
		if err != nil {
			continue
		}
		if sinceLayout.timeOnly {
			today := now.In(location)
			start = time.Date(
				today.Year(), today.Month(), today.Day(),
				start.Hour(), start.Minute(), start.Second(), start.Nanosecond(),
				location,
			)
		}
		return start, nil
	}

	return time.Time{}, fmt.Errorf(
		"--since must be a duration (5m, 2h30m) or a timestamp "+
			"(2006-01-02T15:04:05-07:00, 2006-01-02T15:04:05, 2006-01-02, 15:04): %s",
		sinceStr,
	)
}

// Resolve an optional, exclusive Loki endpoint before opening a log backend.
// With a fixed end, durations and omitted starts are relative to that endpoint.
func logSearchWindow(opts docopt.Opts, location *time.Location, now time.Time, source string, follow bool) (time.Time, time.Time, error) {
	reference := now
	var end time.Time
	if value, err := opts.String("--until"); err == nil {
		if source != LOG_SOURCE_GRAFANA || follow {
			return time.Time{}, time.Time{}, errors.New("--until requires a bounded Grafana log search")
		}
		end, err = time.Parse(time.RFC3339Nano, value)
		if err != nil || end.IsZero() || end.After(now) {
			return time.Time{}, time.Time{}, errors.New("--until must be an RFC3339 timestamp at or before now")
		}
		reference = end
	}
	start := reference.Add(-5 * time.Minute)
	if value, err := opts.String("--since"); err == nil {
		start, err = parseSince(value, location, reference)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
	}
	if !end.IsZero() && !start.Before(end) {
		return time.Time{}, time.Time{}, errors.New("--since must precede --until")
	}
	if start.After(now) {
		return time.Time{}, time.Time{}, fmt.Errorf("--since is in the future: %s", start.In(location).Format(time.RFC3339))
	}
	return start, end, nil
}

func logs(opts docopt.Opts) {
	ctx := context.Background()

	env, _ := opts.String("<env>")
	service, _ := opts.String("<service>")
	blocks, _ := opts["<blocks>"].([]string)
	query, _ := opts.String("--query")

	location := time.Local
	if utc, _ := opts.Bool("--utc"); utc {
		location = time.UTC
	}

	limit := 10000
	if limitStr, err := opts.String("--limit"); err == nil {
		limit, err = strconv.Atoi(limitStr)
		if err != nil {
			panic(err)
		}
	}

	source := LOG_SOURCE_GRAFANA
	if sourceStr, err := opts.String("--source"); err == nil {
		source = sourceStr
	}

	follow, _ := opts.Bool("-f")
	start, end, err := logSearchWindow(opts, location, time.Now(), source, follow)
	if err != nil {
		panic(err)
	}
	var lc logTailClient
	var searchErr error
	switch source {
	case LOG_SOURCE_GRAFANA:
		// connect through the lb with a config-authorized query identity whose
		// password is overlaid from the scoped Grafana vault file
		grafanaConfig := getGrafanaConfig(env)
		queryUser, err := grafanaConfig.QueryUser()
		if err != nil {
			panic(err)
		}
		servicesConfig := getServicesConfig(env)
		grafanaUrl := fmt.Sprintf("https://%s-grafana.%s", env, servicesConfig.DomainNames()[0])
		client := loki.NewClient(grafanaUrl, queryUser.Name, queryUser.Password, location, Out, Err)
		lc = client
		if end.IsZero() {
			searchErr = client.Search(ctx, env, service, blocks, query, start, limit)
		} else {
			searchErr = client.SearchRange(ctx, env, service, blocks, query, start, end, limit)
		}
	case LOG_SOURCE_CLOUDWATCH:
		cloudwatchClient, err := cloudwatchlogs.NewClient(Out, Err)
		if err != nil {
			panic(err)
		}
		lc = cloudwatchClient
		searchErr = cloudwatchClient.Search(ctx, env, service, blocks, query, start, limit)
	default:
		panic(errors.New(fmt.Sprintf("Log source must be one of: %s, %s", LOG_SOURCE_GRAFANA, LOG_SOURCE_CLOUDWATCH)))
	}

	if searchErr != nil {
		loki.WriteRetryAfterDiagnostic(Err.Writer(), searchErr)
		panic(searchErr)
	}

	if follow {
		err = lc.LiveTail(ctx, env, service, blocks, query)
		if err != nil {
			loki.WriteRetryAfterDiagnostic(Err.Writer(), err)
			panic(err)
		}
	}
}

// The lego image certsIssue runs, pinned to an exact v4 release whose flags match
// the arguments below. lego v5 rejects `--accept-tos`, so the unpinned image
// failed every issuance once `latest` moved to v5 (2026-10-12). sidecarctl's
// `certs renew` runs this release with these flags, and its tests read this
// constant (server/sidecarctl/cmd_certs_renew_test.go), so the two move together.
const legoImage = "goacme/lego:v4.35.2"

// The key type of every certificate certsIssue issues, as lego names it: ECDSA
// P-384. Let's Encrypt signs a P-384 leaf with the same P-384 intermediates as a
// P-256 one, so only the leaf's own key changes. P-256 (`ec256`, until
// 2026-12) is no longer issued.
const legoKeyType = "ec384"

// The resolvers through which lego finds each domain's zone and checks its dns
// challenge, unless `certs issue --dns-resolvers` names others: Quad9, Google,
// then Cloudflare. lego tries them in order and moves to the next when one
// fails or has no answer, so no one operator's resolver can stop issuance, for
// any registrar. Naming them also bypasses the docker-internal resolver, which
// can silently drop TXT queries and stall propagation checks.
func certsIssueDefaultDnsResolvers() []string {
	return []string{"9.9.9.9:53", "8.8.8.8:53", "1.1.1.1:53"}
}

// The resolvers of `certs issue --dns-resolvers`, comma-separated host:port in
// the order lego tries them, or the default ones when it is not given.
func certsIssueDnsResolvers(resolvers string) ([]string, error) {
	if strings.TrimSpace(resolvers) == "" {
		return certsIssueDefaultDnsResolvers(), nil
	}
	parsed := []string{}
	for _, resolver := range strings.Split(resolvers, ",") {
		resolver = strings.TrimSpace(resolver)
		if resolver == "" {
			continue
		}
		host, port, err := net.SplitHostPort(resolver)
		if err != nil || host == "" {
			return nil, fmt.Errorf("--dns-resolvers: %q is not host:port", resolver)
		}
		if portNumber, err := strconv.Atoi(port); err != nil || portNumber < 1 || 65535 < portNumber {
			return nil, fmt.Errorf("--dns-resolvers: %q has no valid port", resolver)
		}
		if !slices.Contains(parsed, resolver) {
			parsed = append(parsed, resolver)
		}
	}
	if len(parsed) == 0 {
		return nil, errors.New("--dns-resolvers lists no resolver")
	}
	return parsed, nil
}

// The order certsIssue issues domains in: the env's domains in their order,
// the primary domain first, then any other by name.
func certsIssueDomainOrder(domainNames []string, domainHostnames map[string][]string) []string {
	domains := []string{}
	for _, domain := range domainNames {
		if _, ok := domainHostnames[domain]; ok {
			domains = append(domains, domain)
		}
	}
	others := []string{}
	for domain := range domainHostnames {
		if !slices.Contains(domains, domain) {
			others = append(others, domain)
		}
	}
	sort.Strings(others)
	return append(domains, others...)
}

// The hostnames `certs issue` issues: every hostname of the env, or only the
// --names given (comma-separated). A listed name must be under one of the
// env's domains, whose registrar answers its dns challenge, but it need not be
// served yet: a new top level expose alias must have its certificate before it
// is added, since every front serves every expose alias (Hostnames).
func certsIssueHostnames(allHostnames []string, domains []string, names string) ([]string, error) {
	if strings.TrimSpace(names) == "" {
		return allHostnames, nil
	}
	hostnames := []string{}
	for _, name := range strings.Split(names, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		under := false
		for _, domain := range domains {
			if name == domain || strings.HasSuffix(name, "."+domain) {
				under = true
				break
			}
		}
		if !under {
			return nil, fmt.Errorf("--names: %s is under none of the env's domains %v", name, domains)
		}
		if !slices.Contains(hostnames, name) {
			hostnames = append(hostnames, name)
		}
	}
	if len(hostnames) == 0 {
		return nil, errors.New("--names lists no hostname")
	}
	return hostnames, nil
}

// The lego `docker run` that issues one domain's hostnames, answering the dns
// challenge through the domain's registrar: route53 (credentials from the
// mounted ~/.aws) or cloudflare (cloudflareDnsApiToken, the domain's dns api
// token; unused for route53). Certificates land in legoHome. lego finds the
// zone and checks the challenge through dnsResolvers, in order.
// The token goes by name only (`-e CF_DNS_API_TOKEN`), its value in the docker
// client's environment (withSecretEnv), so no argv, ps listing, sudo log or
// runAndLog line holds it. The container is removed when lego exits, since an
// exited container keeps its environment, the token included, in docker's
// store (docker inspect).
func certsIssueLegoCommand(
	registrar string,
	hostnames []string,
	adminEmail string,
	legoHome string,
	userHome string,
	cloudflareDnsApiToken string,
	dnsResolvers []string,
) (*exec.Cmd, error) {
	if len(dnsResolvers) == 0 {
		// lego would fall back to the docker-internal resolver
		return nil, errors.New("no dns resolvers for lego")
	}
	args := []string{"--rm"}
	secretEnvValues := map[string]string{}
	// registrar-specific lego flags, placed after the image name
	var legoArgs []string
	switch registrar {
	case "route53":
		args = append(args, []string{
			// see https://go-acme.github.io/lego/dns/route53/
			"-e", "AWS_PROPAGATION_TIMEOUT=600",
			"-e", "AWS_POLLING_INTERVAL=30",
			"-e", "AWS_MAX_RETRIES=8",
			"-v", fmt.Sprintf("%s/.aws:/root/.aws:z", userHome),
		}...)
		legoArgs = append(legoArgs,
			// route53 gates on INSYNC, so skip the authoritative recheck
			"--dns.propagation-disable-ans",
		)
	case "cloudflare":
		args = append(args, []string{
			// see https://go-acme.github.io/lego/dns/cloudflare/
			"-e", "CF_DNS_API_TOKEN",
		}...)
		secretEnvValues["CF_DNS_API_TOKEN"] = cloudflareDnsApiToken
		legoArgs = append(legoArgs,
			// cloudflare's api returns before its anycast edge converges;
			// a checkless flat wait avoids validating one attempt behind
			"--dns.propagation-wait", "20s",
		)
	default:
		return nil, fmt.Errorf(
			"unsupported registrar %q in services.yml domains (expected route53 or cloudflare)",
			registrar,
		)
	}
	args = append(args, []string{
		"-v", fmt.Sprintf("%s:/.lego:Z", legoHome),
		legoImage,
		"--accept-tos",
		"--key-type", legoKeyType,
		"--dns", registrar,
		"--email", adminEmail,
	}...)
	// one flag per resolver, in the order lego tries them
	for _, resolver := range dnsResolvers {
		args = append(args, "--dns.resolvers", resolver)
	}
	args = append(args, legoArgs...)
	for _, host := range hostnames {
		args = append(args, []string{
			"--domains", host,
		}...)
	}
	args = append(args, "run")

	return withSecretEnv(docker("run", args...), secretEnvValues), nil
}

func certsIssue(opts docopt.Opts) {
	warpState := getWarpState()

	env, _ := opts.String("<env>")

	servicesConfig := getServicesConfig(env)
	names, _ := opts.String("--names")
	allHostnames, err := certsIssueHostnames(servicesConfig.Hostnames(env, []string{}), servicesConfig.DomainNames(), names)
	if err != nil {
		panic(err)
	}
	dnsResolversOption, _ := opts.String("--dns-resolvers")
	dnsResolvers, err := certsIssueDnsResolvers(dnsResolversOption)
	if err != nil {
		panic(err)
	}
	domainRegistrars := servicesConfig.DomainRegistrars()

	Out.Printf("Issuing certs for the following hosts:\n")
	for _, host := range allHostnames {
		Out.Printf("- %s\n", host)
	}
	Out.Printf("**important**: you must deploy these to the target environment **before** moving them from all/tls.pending to all/tls.")
	Out.Printf("Checking dns challenges through %s\n", strings.Join(dnsResolvers, ", "))

	userHome, err := os.UserHomeDir()
	if err != nil {
		panic(err)
	}

	legoHome := filepath.Join(
		warpState.warpSettings.RequireVaultHome(),
		".lego",
		fmt.Sprintf("lego.%d", time.Now().UnixMilli()),
	)
	err = os.MkdirAll(legoHome, 0777)
	if err != nil {
		panic(err)
	}

	year, month, day := time.Now().Date()
	tlsHome := filepath.Join(
		warpState.warpSettings.RequireVaultHome(),
		"all",
		"tls.pending",
		fmt.Sprintf("%d.%d.%d", year, month, day),
	)
	err = os.MkdirAll(tlsHome, 0755)
	if err != nil {
		panic(err)
	}

	Out.Printf("Lego from %s to %s\n", legoHome, tlsHome)

	writeCertFile := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0600); err != nil {
			panic(fmt.Errorf("write %s: %w", path, err))
		}
		Out.Printf("Wrote %s\n", path)
	}

	domainHostnames := map[string][]string{}
	for _, host := range allHostnames {
		var domain string
		if hostParts := strings.Split(host, "."); 2 < len(hostParts) {
			domain = strings.Join(hostParts[len(hostParts)-2:], ".")
		} else {
			domain = host
		}
		domainHostnames[domain] = append(domainHostnames[domain], host)
	}

	// a domain that fails does not stop the others: each is issued in turn,
	// the primary first, and the run fails at the end if any failed
	issuedDomains := []string{}
	failedDomains := []string{}
	failedHostnames := []string{}
	for _, domain := range certsIssueDomainOrder(servicesConfig.DomainNames(), domainHostnames) {
		hostnames := domainHostnames[domain]

		adminEmail := fmt.Sprintf("admin@%s", domain)

		registrar := domainRegistrars[domain]

		Out.Printf("[%s]issue certs for %s (%s)...\n", domain, strings.Join(hostnames, ","), adminEmail)

		err := retry(4, func() error {
			var cloudflareDnsApiToken string
			if registrar == "cloudflare" {
				cfCredentialsPath := fmt.Sprintf("%s/.cloudflare/credentials", userHome)
				data, err := os.ReadFile(cfCredentialsPath)
				if err != nil {
					return fmt.Errorf("read cloudflare credentials: %w", err)
				}

				var cfCredentials struct {
					DnsApiTokens map[string]string `yaml:"cloudflare_dns_api_tokens"`
				}
				err = yaml.Unmarshal(data, &cfCredentials)
				if err != nil {
					return yamlerror.Decode(cfCredentialsPath, data, &cfCredentials, err)
				}
				if token := cfCredentials.DnsApiTokens[domain]; token == "" {
					return fmt.Errorf(
						"no cloudflare_dns_api_tokens entry for %q in %s",
						domain, cfCredentialsPath,
					)
				}
				cloudflareDnsApiToken = cfCredentials.DnsApiTokens[domain]
			}
			cmd, err := certsIssueLegoCommand(registrar, hostnames, adminEmail, legoHome, userHome, cloudflareDnsApiToken, dnsResolvers)
			if err != nil {
				return err
			}
			// lego's output is the only diagnostic for a failed issuance
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			return runAndLog(cmd)
		})
		if err != nil {
			Out.Printf("[%s]cert issuance failed after retries (see lego output above): %s\n", domain, err)
			failedDomains = append(failedDomains, domain)
			failedHostnames = append(failedHostnames, hostnames...)
			continue
		}

		for _, host := range hostnames {
			var certName string
			if strings.HasPrefix(host, "*.") {
				certName = fmt.Sprintf("star.%s", host[len("*."):])
			} else {
				certName = host
			}

			crtBytes, err := os.ReadFile(filepath.Join(
				legoHome,
				"certificates",
				fmt.Sprintf("%s.crt", hostnames[0]),
			))
			if err != nil {
				panic(err)
			}

			caBytes, err := os.ReadFile(filepath.Join(
				legoHome,
				"certificates",
				fmt.Sprintf("%s.issuer.crt", hostnames[0]),
			))
			if err != nil {
				panic(err)
			}

			keyBytes, err := os.ReadFile(filepath.Join(
				legoHome,
				"certificates",
				fmt.Sprintf("%s.key", hostnames[0]),
			))
			if err != nil {
				panic(err)
			}

			pemBytes := []byte{}
			pemBytes = append(pemBytes, crtBytes...)
			if !strings.Contains(string(crtBytes), strings.TrimSpace(string(caBytes))) {
				pemBytes = append(pemBytes, []byte("\n")...)
				pemBytes = append(pemBytes, caBytes...)
			}

			tlsDir := filepath.Join(tlsHome, certName)
			err = os.MkdirAll(tlsDir, 0700)
			if err != nil {
				panic(err)
			}

			writeCertFile(filepath.Join(tlsDir, fmt.Sprintf("%s.crt", certName)), crtBytes)
			writeCertFile(filepath.Join(tlsDir, "ca.crt"), caBytes)
			writeCertFile(filepath.Join(tlsDir, fmt.Sprintf("%s.key", certName)), keyBytes)
			writeCertFile(filepath.Join(tlsDir, fmt.Sprintf("%s.pem", certName)), pemBytes)
		}
		issuedDomains = append(issuedDomains, domain)
	}

	os.RemoveAll(legoHome)
	Out.Printf("Removed %s\n", legoHome)

	issued := "none"
	if 0 < len(issuedDomains) {
		issued = strings.Join(issuedDomains, ", ")
	}
	Out.Printf("Issued: %s\n", issued)
	if 0 < len(failedDomains) {
		Out.Printf("Failed: %s\n", strings.Join(failedDomains, ", "))
		again := fmt.Sprintf("warpctl certs issue %s --names='%s'", env, strings.Join(failedHostnames, ","))
		if strings.TrimSpace(dnsResolversOption) != "" {
			again += fmt.Sprintf(" --dns-resolvers=%s", strings.Join(dnsResolvers, ","))
		}
		Out.Printf("To issue the failed domains again: %s\n", again)
		panic(fmt.Errorf("cert issuance failed for %s", strings.Join(failedDomains, ", ")))
	}
}
