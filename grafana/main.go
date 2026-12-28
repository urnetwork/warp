package main

// The Warp Grafana service bundles Grafana, Loki, and Mimir behind a Go HTTP
// front. Host-managed Fluent Bit ships container journals into the push route.
// on the warp allocated port for service port 80 (WARP_PORTS):
//   /status         -> warp status (no auth)
//   /loki/api/v1/push -> loki, basic auth for service users with the push role
//   /loki/...       -> loki, basic auth for service users with the query role
//   /metrics/job/... -> stats push receiver (see push.go), push role
//   /metrics, /metrics/... -> 404 (grafana's own process metrics are not
//                      published; see withoutGrafanaMetrics)
//   /api/v1/push    -> mimir remote write, push role
//   /prometheus/... -> mimir query api, query role
//   /stats          -> public dashboards directory (html, no auth), less
//                      the dashboards tagged unlisted (see publicIndex)
//   /stats.json     -> public stats feed (json, no auth): the network
//                      operator stats contract fields derived from mimir
//                      (see stats.go) plus the public dashboards directory
//   /               -> grafana ui (grafana handles its own auth)
// on :<local_port from grafana.yml> (SO_REUSEPORT, stable across redeploys),
// bound to loopback, the host's LAN route, and any explicitly configured
// publish route such as its management VPN address — the publish port for
// services on the host (and fluent-bit on non-grafana hosts):
//   /loki/api/v1/push -> loki, push role
//   /metrics/job/... -> stats push receiver (see push.go), push role
//   /api/v1/push    -> mimir remote write, push role
// and, on the loopback binding of that port only, the read routes the
// co-located grafana provisions as its datasources — the loki/mimir child
// ports rotate per deploy and per host, and grafana's datasource rows are
// shared fleet-wide through the env postgres, so the datasources must name
// this stable port instead (see renderGrafanaConfig):
//   /loki/...       -> loki query api (no auth, loopback only)
//   /prometheus/... -> mimir query api (no auth, loopback only)
// grafana, loki, and mimir listen on the warp allocated internal ports for
// the service ports declared in services.yml (WARP_PORTS)
//
// grafana state lives in the env postgres (see vault grafana.yml).
// loki instances on the service hosts form a ring over the host lan
// (settings.yml routes) and store chunks in minio (s3). mimir's ring and the
// grafana alertmanagers' cluster form there too. The front owns their fixed
// ports on the route net and forwards allowlisted ring peers to the children.
//
// The parent and all children run as the image's fixed unprivileged identity.
// Ordinary settings come from config; grafana.yml and Main's carto.yml are
// mounted from vault. The CARTO key is read at runtime, never baked into an image.

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	dto "github.com/prometheus/client_model/go"
	"gopkg.in/yaml.v3"

	"github.com/urnetwork/warp"
)

// alert rules for grafana unified alerting, written to the
// provisioning/alerting dir at start (see renderGrafanaConfig).
// the rules query the provisioned warp-mimir datasource.
// contact points and notification policies are not file provisioned: they
// live in the grafana database, written through the provisioning API by
// `bringyourctl grafana reconcile-alerting` (server repo) and in the ui
//
//go:embed alerting/*.yml
var alertingFs embed.FS

// recording rules for the mimir ruler, written to its local rule store at
// start (see writeMimirRecordingRules). They pre-aggregate the heavy panels of
// the server repo's default dashboards.
//
//go:embed recording/*.yml
var recordingFs embed.FS

// this value is set via the linker, e.g.
// -ldflags "-X main.Version=$WARP_VERSION-$WARP_VERSION_CODE"
var Version string

const runDir = "/run/warp-grafana"
const grafanaSecretsPath = "/srv/warp/secrets/grafana.yml"
const cartoSecretsPath = "/srv/warp/secrets/carto.yml"

// service ports declared in services.yml.
// warp allocates a unique internal port per deploy for each,
// exposed via WARP_PORTS. grafana, loki, and mimir listen on the
// allocated internal ports (see `servicePortToHostPort`)
const grafanaServicePort = 3000
const lokiServicePort = 3101
const mimirServicePort = 3201

// the default stable local publish address (local_port in grafana.yml).
// the go front owns this listener with SO_REUSEPORT, so that the old and new
// containers both serve it during a redeployment overlap (loki and mimir
// expose no reuseport option). A candidate joins this listener pool only after
// its co-located children answer their direct readiness endpoints. alloy pushes
// logs here, and services on the host publish logs and stats to grafana here
const defaultLocalPort = 3100

// The ring ports and the alertmanager gossip port the front binds on the route
// net. They MUST stay outside warp's 7000-20000 allocation and outside every
// host's local (ephemeral) port range: below the edges' "20000 60999", and in
// ip_local_reserved_ports on the proxy hosts, whose range is "1024 65535" (xops
// main/ansible/inventory.yml and playbook-edges.yml). Otherwise a co-located
// service grabs one as an ephemeral SOURCE port and the front's LISTEN bind
// loses the race ("address already in use"). Between redis (6379) and warp
// (7000): ring grpc=6490/6491, ring gossip=6492/6493, alertmanager gossip=6495.
const defaultGrpcPort = 6490
const defaultMimirGrpcPort = 6491
const defaultGossipPort = 6492
const defaultMimirGossipPort = 6493
const defaultAlertmanagerGossipPort = 6495

// The grafana alertmanager's own gossip listener, which the front forwards
// defaultAlertmanagerGossipPort to, takes the first of these that is free on
// the route address (pickAlertmanagerGossipListenPort): during a redeploy the
// old container's alertmanager holds one and the new container takes the
// other, as warp hands a new container the first free internal port.
//
// They are not warp ports, unlike the loki and mimir child listeners. warpctl's
// run worker DNATs every block's external and internal ports for every LOCAL
// destination except loopback (initBlockRedirect: nat PREROUTING and OUTPUT,
// --dst-type LOCAL ! -d 127.0.0.0/8) to the docker network ip. The loki and
// mimir children listen on loopback, which that skips. The alertmanager's
// listener cannot: memberlist sends its udp from its listening socket, and a
// packet with a loopback source cannot leave the host. So it binds the route
// address, and on a warp port the front's dial to it was DNATed to the docker
// network ip, where nothing listens. Every peer's join then read a reset, and
// the alertmanagers never clustered (2026-11-17 to 11-20: six copies of every
// notification). The same rules as the ring ports apply: outside warp's
// 7000-20000, below the edges' local port range, and reserved on the proxy
// hosts (xops inventory.yml ip_local_reserved_ports) before a deploy binds them.
var alertmanagerGossipListenPorts = []int{6496, 6497}

const defaultMinioPort = 23900
const defaultReplicationFactor = 3
const defaultRetention = "744h"
const defaultMimirRetention = "2160h"

// The loki bucket prefix of the compactor's chunk deletion marks, beside the
// tenant's chunks (fake/) and the index (index/). Loki requires the slash.
const lokiDeletionMarkerPrefix = "deletion-markers/"

// Mimir's per-tenant distributor token bucket defaults
// (-distributor.ingestion-rate-limit, -distributor.ingestion-burst-size),
// which the children run with when grafana.yml omits the setting.
const defaultMimirIngestionRate = 10000
const defaultMimirIngestionBurstSize = 200000
const lokiDatasourceUid = "warp-loki"
const logsDrilldownPluginID = "grafana-lokiexplore-app"
const logsDrilldownExplorePath = "/a/grafana-lokiexplore-app/explore"
const maxLokiPushBodyBytes = 16 * 1024 * 1024
const maxMimirPushBodyBytes = 32 * 1024 * 1024
const maxRingTcpSessions = 256
const maxRingUdpSessions = 256
const maxRingUdpDatagramsPerSecond = 1024
const ringTcpKeepAlivePeriod = 30 * time.Second
const ringTcpWriteTimeout = 60 * time.Second
const ringUdpIdleTimeout = 60 * time.Second
const childListenAddress = "127.0.0.1"

// Child readiness, used for two different jobs off the same probes.
//
// The deploy poll (warpctl pollContainerStatus, 120s budget) reads /status to
// decide this container may take over from the old one. A front that answers
// ok the moment it binds installs a container whose loki or mimir never
// finished starting, and the deploy reads as a success: front=200 graf=200
// up=1 restarts=0 while every log query 503s (SIGNALS.md 11.2, and 11.13 for
// the variant where the child process is up but some of its modules are not).
// So /status stays an error until each child has answered its own readiness
// endpoint at least once.
//
// The supervisor (warp.Child HealthCheck) reuses the same probes to restart a
// child that is running but wedged. Exit is otherwise the only signal, and a
// wedged loki never exits.
const childReadyTimeout = 5 * time.Second
const readinessCheckInterval = 2 * time.Second
const childHealthCheckInterval = 30 * time.Second

// A child that has been failing its readiness endpoint this long is restarted.
// Well under the 16h a wedged loki survived on 2026-08-17, and well over both
// a cold start and the unready window a rolling fleet deploy opens: loki and
// mimir gate /ready on their rings, which go unhealthy while peers cycle.
// Loki's WAL replay has no such bound, so its probe also passes while the
// replay advances (lokiHealthCheck).
const childUnhealthyTimeout = 10 * time.Minute

// Loki 3.7 sets this gauge to 1 from the start of its WAL replay until the
// recoverer closes (pkg/ingester/ingester.go starting).
const lokiWalReplayActiveMetric = "loki_ingester_wal_replay_active"

// The counters a replaying loki advances (pkg/ingester/metrics.go). Reading
// the checkpoint and the segments grows the recovered and duplicate counters.
// Above the replay memory ceiling the reads wait for a replay flush, which
// grows only the flushed chunks, one per chunk stored.
var lokiWalReplayProgressMetrics = []string{
	"loki_ingester_wal_recovered_bytes_total",
	"loki_ingester_wal_recovered_entries_total",
	"loki_ingester_wal_duplicate_entries_total",
	"loki_ingester_chunks_flushed_total",
}

// External ports are advertised to peers and owned by the Go front with
// reuse-port so old and new containers coexist during a redeploy. Internal
// ports are unique child listeners; the front proxies each external port to
// its loopback child because Loki and Mimir cannot set reuse-port themselves.
type ringProxyPorts struct {
	grpcExternal   int
	grpcInternal   int
	gossipExternal int
	gossipInternal int
}

// Fixed-capacity tokens are safe for concurrent stream accept/release calls.
type ringSessionLimiter struct {
	tokens chan struct{}
}

// Creates a nonblocking fixed-capacity limiter.
func newRingSessionLimiter(capacity int) *ringSessionLimiter {
	return &ringSessionLimiter{tokens: make(chan struct{}, capacity)}
}

// Reserves a session without stalling the accept loop.
func (self *ringSessionLimiter) tryAcquire() bool {
	select {
	case self.tokens <- struct{}{}:
		return true
	default:
		return false
	}
}

// Returns one previously acquired session.
func (self *ringSessionLimiter) release() {
	<-self.tokens
}

// Fixed one-second source-address window for datagram admission.
type ringDatagramRate struct {
	windowStart time.Time
	datagrams   int
}

// Admits at most the configured count per one-second window.
func (self *ringDatagramRate) allow(now time.Time, limit int) bool {
	if self.windowStart.IsZero() || time.Second <= now.Sub(self.windowStart) {
		self.windowStart = now
		self.datagrams = 0
	}
	if limit <= self.datagrams {
		return false
	}
	self.datagrams += 1
	return true
}

// Enforces the aggregate datagram source-session cap.
func ringUdpSessionAvailable(sessionCount int) bool {
	return sessionCount < maxRingUdpSessions
}

// Per-host settings from config/<env>/settings.yml.
type HostSettings struct {
	EnvVars map[string]string `yaml:"env_vars,omitempty"`
	Routes  map[string]string `yaml:"routes,omitempty"`
}

// Ordinary fields come from config/<env>/grafana.yml; credential fields are
// overlaid from the scoped /srv/warp/secrets/grafana.yml mount.
type GrafanaConfig struct {
	// the stable local publish port on every host
	LocalPort int `yaml:"local_port,omitempty"`
	// PublishRoutes maps a host to an additional exact address that may accept
	// authenticated ingestion. Production uses the management VPN address so
	// offsite Planetoid never sends backup telemetry through the public front.
	PublishRoutes map[string]string `yaml:"publish_routes,omitempty"`
	Grafana       *GrafanaUiConfig  `yaml:"grafana,omitempty"`
	Postgres      *PostgresConfig   `yaml:"postgres,omitempty"`
	Redis         *RedisConfig      `yaml:"redis,omitempty"`
	Minio         *MinioConfig      `yaml:"minio,omitempty"`
	Loki          *LokiConfig       `yaml:"loki,omitempty"`
	Mimir         *MimirConfig      `yaml:"mimir,omitempty"`
	Users         []*ServiceUser    `yaml:"users,omitempty"`
	// Grafana's email transport, from the scoped secret file only (smtp.go)
	Smtp *SmtpConfig `yaml:"smtp,omitempty"`
}

// Administrator credential for the dashboard child.
type GrafanaUiConfig struct {
	AdminPassword string `yaml:"admin_password,omitempty"`
}

// Database topology with its password overlaid from scoped secrets.
type PostgresConfig struct {
	Hostname string `yaml:"hostname,omitempty"`
	Port     int    `yaml:"port,omitempty"`
	User     string `yaml:"user,omitempty"`
	Password string `yaml:"password,omitempty"`
	Database string `yaml:"database,omitempty"`
}

// Cache topology with its optional password overlaid from scoped secrets.
type RedisConfig struct {
	Hostname string `yaml:"hostname,omitempty"`
	Port     int    `yaml:"port,omitempty"`
	// the redis database for grafana, apart from the other redis users
	Database int    `yaml:"database,omitempty"`
	Password string `yaml:"password,omitempty"`
}

// Object-storage topology with credentials overlaid from scoped secrets.
type MinioConfig struct {
	Hostname  string `yaml:"hostname,omitempty"`
	Port      int    `yaml:"port,omitempty"`
	AccessKey string `yaml:"access_key,omitempty"`
	SecretKey string `yaml:"secret_key,omitempty"`
	Bucket    string `yaml:"bucket,omitempty"`
}

// Log storage replication, retention, and quota settings.
type LokiConfig struct {
	ReplicationFactor int    `yaml:"replication_factor,omitempty"`
	Retention         string `yaml:"retention,omitempty"`
	// a hard quota on the minio bucket,
	// applied by the minio playbook (not by this service).
	// retention is the primary control and should keep usage
	// well below the quota
	MaxStorage string `yaml:"max_storage,omitempty"`
}

// Metrics storage replication, retention, and quota settings.
type MimirConfig struct {
	ReplicationFactor int    `yaml:"replication_factor,omitempty"`
	Retention         string `yaml:"retention,omitempty"`
	// In-memory series per tenant across the cluster, before replication.
	// Omission keeps Mimir's default; an explicit zero disables this limit.
	MaxGlobalSeriesPerUser *int `yaml:"max_global_series_per_user,omitempty"`
	// Tenant samples/s across all distributors. Each distributor admits this
	// divided by the healthy distributors, and publishers reach the distributor
	// co-located with their front, so size it for the hottest distributor.
	// Omission keeps Mimir's 10000 default; the value must be positive.
	IngestionRate *float64 `yaml:"ingestion_rate,omitempty"`
	// Token-bucket burst in samples, applied whole on each distributor; it must
	// exceed the largest single push and be at least the tenant ingestion_rate
	// (counting Mimir's defaults for an omitted setting). Omission keeps
	// Mimir's 200000 default.
	IngestionBurstSize *int `yaml:"ingestion_burst_size,omitempty"`
	// see LokiConfig.MaxStorage
	MaxStorage string `yaml:"max_storage,omitempty"`
	Bucket     string `yaml:"bucket,omitempty"`
}

// One role-scoped HTTP Basic Auth identity.
type ServiceUser struct {
	Name     string   `yaml:"name,omitempty"`
	Password string   `yaml:"password,omitempty"`
	Roles    []string `yaml:"roles,omitempty"`
}

// Requires a nonempty process environment setting.
func requireEnv(name string) string {
	value := os.Getenv(name)
	if value == "" {
		panic(errors.New(fmt.Sprintf("%s must be set.", name)))
	}
	return value
}

// Resolves the Warp-allocated internal port for a declared service port, with
// the service port itself as the non-host-networking fallback.
func servicePortToHostPort(servicePort int) int {
	if hostPort, err := warp.ServiceHostPort(servicePort); err == nil {
		return hostPort
	}
	return servicePort
}

// requireServiceHostPort returns the unique internal port warp allocated for a
// declared service port. Unlike servicePortToHostPort it does NOT fall back to
// the service port itself: a ring port missing from WARP_PORTS means it was not
// declared in services.yml {tcp,udp}_stream_ports, which would otherwise
// silently bind the wrong port, so fail loudly at startup instead.
func requireServiceHostPort(servicePort int) int {
	hostPort, err := warp.ServiceHostPort(servicePort)
	if err != nil {
		panic(fmt.Errorf("ring port %d must be declared in services.yml {tcp,udp}_stream_ports: %w", servicePort, err))
	}
	return hostPort
}

func loadYaml(path string, out any) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		panic(err)
	}
}

// loadSecretYaml reads a secret document like loadYaml, but a decode error
// names only its line numbers: YAML errors quote the document's values, such
// as a password written where a number belongs.
func loadSecretYaml(path string, out any) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := unmarshalSecretYaml(data, out); err != nil {
		panic(fmt.Errorf("%s: %w", path, err))
	}
}

var yamlErrorLinePattern = regexp.MustCompile(`line \d+`)

func unmarshalSecretYaml(data []byte, out any) error {
	if err := yaml.Unmarshal(data, out); err != nil {
		lines := yamlErrorLinePattern.FindAllString(err.Error(), 8)
		if len(lines) == 0 {
			return errors.New("invalid YAML")
		}
		return fmt.Errorf("invalid YAML (%s)", strings.Join(lines, ", "))
	}
	return nil
}

func writeFile(path string, data string, mode os.FileMode) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		panic(err)
	}
}

// Overlays only credentials from the scoped secret file and joins service users
// by name so the secret document cannot add or change an authorization role.
// The email transport (smtp) is the one section taken whole from the secret
// file: it carries a credential and grants no role.
func mergeGrafanaConfig(config GrafanaConfig, secrets GrafanaConfig) (GrafanaConfig, error) {
	if config.Smtp != nil {
		return GrafanaConfig{}, errors.New("ordinary Grafana config contains smtp, which belongs in the scoped vault grafana.yml with its credential")
	}
	config.Smtp = secrets.Smtp
	if config.Grafana != nil && config.Grafana.AdminPassword != "" {
		return GrafanaConfig{}, errors.New("ordinary Grafana config contains the admin password")
	}
	if config.Postgres != nil && config.Postgres.Password != "" {
		return GrafanaConfig{}, errors.New("ordinary Grafana config contains the PostgreSQL password")
	}
	if config.Redis != nil && config.Redis.Password != "" {
		return GrafanaConfig{}, errors.New("ordinary Grafana config contains the Redis password")
	}
	if config.Minio != nil && (config.Minio.AccessKey != "" || config.Minio.SecretKey != "") {
		return GrafanaConfig{}, errors.New("ordinary Grafana config contains object-storage credentials")
	}
	if secrets.Grafana != nil {
		if config.Grafana == nil {
			config.Grafana = &GrafanaUiConfig{}
		}
		config.Grafana.AdminPassword = secrets.Grafana.AdminPassword
	}
	if secrets.Postgres != nil {
		if config.Postgres == nil {
			config.Postgres = &PostgresConfig{}
		}
		config.Postgres.Password = secrets.Postgres.Password
	}
	if secrets.Redis != nil {
		if config.Redis == nil {
			config.Redis = &RedisConfig{}
		}
		config.Redis.Password = secrets.Redis.Password
	}
	if secrets.Minio != nil {
		if config.Minio == nil {
			config.Minio = &MinioConfig{}
		}
		config.Minio.AccessKey = secrets.Minio.AccessKey
		config.Minio.SecretKey = secrets.Minio.SecretKey
	}

	configUsers := map[string]*ServiceUser{}
	for _, configUser := range config.Users {
		if configUser == nil || configUser.Name == "" {
			return GrafanaConfig{}, errors.New("ordinary Grafana config has an unnamed service user")
		}
		if configUser.Password != "" {
			return GrafanaConfig{}, fmt.Errorf("ordinary Grafana config contains password for %q", configUser.Name)
		}
		if configUsers[configUser.Name] != nil {
			return GrafanaConfig{}, fmt.Errorf("ordinary Grafana config repeats service user %q", configUser.Name)
		}
		configUsers[configUser.Name] = configUser
	}
	secretUsers := map[string]bool{}
	for _, secretUser := range secrets.Users {
		if secretUser == nil || secretUser.Name == "" {
			return GrafanaConfig{}, errors.New("Grafana secret has an unnamed service user")
		}
		if 0 < len(secretUser.Roles) {
			return GrafanaConfig{}, fmt.Errorf("Grafana secret contains roles for %q", secretUser.Name)
		}
		if secretUsers[secretUser.Name] {
			return GrafanaConfig{}, fmt.Errorf("Grafana secret repeats service user %q", secretUser.Name)
		}
		secretUsers[secretUser.Name] = true
		configUser := configUsers[secretUser.Name]
		if configUser == nil {
			return GrafanaConfig{}, fmt.Errorf("Grafana secret user %q is absent from ordinary config", secretUser.Name)
		}
		configUser.Password = secretUser.Password
	}
	for _, configUser := range config.Users {
		if 0 < len(configUser.Roles) && configUser.Password == "" {
			return GrafanaConfig{}, fmt.Errorf("Grafana service user %q has roles but no password", configUser.Name)
		}
	}
	slices.SortFunc(config.Users, func(a *ServiceUser, b *ServiceUser) int {
		return strings.Compare(a.Name, b.Name)
	})
	return config, nil
}

// requireRingHosts reads the placement computed by warpctl. Keeping services.yml
// out of this container prevents topology metadata from expanding vault access.
func requireRingHosts() []string {
	ringHostsValue := requireEnv("WARP_RING_HOSTS")
	ringHosts := []string{}
	for _, ringHost := range strings.Split(ringHostsValue, ",") {
		ringHost = strings.TrimSpace(ringHost)
		if ringHost != "" {
			ringHosts = append(ringHosts, ringHost)
		}
	}
	if len(ringHosts) == 0 {
		panic(errors.New("WARP_RING_HOSTS must contain at least one host"))
	}
	slices.Sort(ringHosts)
	return ringHosts
}

// main renders the three child configurations and owns their authenticated
// front, exact-address local publisher, and bounded route-network ring proxies.
func main() {
	env := requireEnv("WARP_ENV")
	domain := requireEnv("WARP_DOMAIN")
	host := requireEnv("WARP_HOST")
	configHome := requireEnv("WARP_CONFIG")

	allHostSettings := map[string]*HostSettings{}
	loadYaml(filepath.Join(configHome, "settings.yml"), &allHostSettings)
	hostSettings, ok := allHostSettings[host]
	if !ok || hostSettings == nil {
		panic(errors.New(fmt.Sprintf("Host %s not present in settings.yml", host)))
	}

	lanIp, ok := hostSettings.Routes[host]
	if !ok {
		panic(errors.New(fmt.Sprintf("Host %s not present in settings.yml routes", host)))
	}

	var ordinaryGrafanaConfig GrafanaConfig
	loadYaml(filepath.Join(configHome, "grafana.yml"), &ordinaryGrafanaConfig)
	var secretGrafanaConfig GrafanaConfig
	loadSecretYaml(grafanaSecretsPath, &secretGrafanaConfig)
	grafanaConfig, err := mergeGrafanaConfig(ordinaryGrafanaConfig, secretGrafanaConfig)
	if err != nil {
		panic(err)
	}
	var cartoAPIKey string
	if env == "main" {
		cartoAPIKey, err = loadCartoAPIKey(cartoSecretsPath)
		if err != nil {
			panic(err)
		}
	}

	lokiHttpPort := servicePortToHostPort(lokiServicePort)
	grafanaHttpPort := servicePortToHostPort(grafanaServicePort)
	mimirHttpPort := servicePortToHostPort(mimirServicePort)

	localPort := defaultLocalPort
	if grafanaConfig.LocalPort != 0 {
		localPort = grafanaConfig.LocalPort
	}
	publishIps, err := configuredPublishIps(host, lanIp, grafanaConfig.PublishRoutes)
	if err != nil {
		panic(err)
	}

	ringHosts := requireRingHosts()
	warp.Err.Printf("Ring hosts for grafana: %v\n", ringHosts)

	alertmanagerListenPort, err := pickAlertmanagerGossipListenPort(lanIp, alertmanagerGossipListenPorts)
	if err != nil {
		panic(err)
	}
	warp.Err.Printf("Alertmanager gossip listener for grafana: %s\n", alertmanagerGossipListenAddr(lanIp, alertmanagerListenPort))

	lokiConfigPath, lokiRing := renderLokiConfig(host, lanIp, lokiHttpPort, hostSettings, ringHosts, &grafanaConfig)
	mimirConfigPath, mimirRing := renderMimirConfig(host, lanIp, mimirHttpPort, hostSettings, ringHosts, &grafanaConfig)
	grafanaIniPath := renderGrafanaConfig(env, domain, lanIp, grafanaHttpPort, alertmanagerListenPort, localPort, hostSettings, ringHosts, &grafanaConfig, cartoAPIKey)

	frontEvent := warp.NewEvent()
	eventClose := frontEvent.SetOnSignals(syscall.SIGQUIT, syscall.SIGTERM)
	defer eventClose()
	childEvent := warp.NewEvent()

	childWaitGroup := &sync.WaitGroup{}

	// loki and mimir are supervised on readiness as well as on exit: both
	// start their modules asynchronously, so either can end up alive and
	// permanently useless with nothing to restart it (SIGNALS.md 11.13).
	// Grafana is deliberately left on exit-only supervision -- its health
	// tracks the shared postgres, and restarting it does not fix what it is
	// reporting
	readyChecks := childReadyChecks(
		lokiHttpPort,
		mimirHttpPort,
		grafanaHttpPort,
		grafanaConfig.Grafana.AdminPassword,
	)

	childWaitGroup.Add(1)
	go func() {
		defer childWaitGroup.Done()
		lokiSettings := lokiChildSettings(readyChecks, lokiHttpPort)
		warp.Child(childEvent, "loki", lokiSettings, "/usr/local/sbin/loki", fmt.Sprintf("-config.file=%s", lokiConfigPath))
	}()

	childWaitGroup.Add(1)
	go func() {
		defer childWaitGroup.Done()
		mimirSettings := mimirChildSettings(readyChecks)
		warp.Child(childEvent, "mimir", mimirSettings, "/usr/local/sbin/mimir", fmt.Sprintf("-config.file=%s", mimirConfigPath))
	}()

	childWaitGroup.Add(1)
	go func() {
		defer childWaitGroup.Done()
		warp.Child(
			childEvent,
			"grafana",
			grafanaChildSettings(),
			"/usr/share/grafana/bin/grafana",
			"server",
			fmt.Sprintf("--config=%s", grafanaIniPath),
			"--homepath=/usr/share/grafana",
		)
	}()

	err = serveBeforeStoppingChildren(frontEvent, childEvent, func() error {
		return serve(frontEvent, env, host, lanIp, publishIps, ringHosts, hostSettings, &grafanaConfig, readyChecks, lokiHttpPort, grafanaHttpPort, mimirHttpPort, alertmanagerListenPort, localPort, lokiRing, mimirRing)
	})

	// Wait for the children after every accepting front has drained. Loki and
	// Mimir can then flush without an old SO_REUSEPORT listener accepting new
	// writes against a child that is already stopping.
	childWaitGroup.Wait()

	if err != nil {
		panic(err)
	}
}

// Drains every public and host-local front before stopping its co-located
// children. During a rolling replacement, the old and new fronts share stable
// SO_REUSEPORT listeners. Stopping a child from the same cancellation event as
// its front leaves the old socket eligible for new requests while its Mimir or
// Loki listener is already gone, turning otherwise valid pushes into 502s.
//
// frontEvent is set again after serveFn returns so a listener failure also
// retires the readiness and ring-proxy goroutines before child shutdown.
func serveBeforeStoppingChildren(frontEvent *warp.Event, childEvent *warp.Event, serveFn func() error) error {
	err := serveFn()
	frontEvent.Set()
	childEvent.Set()
	return err
}

// envInterpolateRe matches the vault `{{ env:KEY }}` value convention
// (server env.go translateString): grafana.yml values may thread env vars,
// e.g. `minio.hostname: "{{ env:BRINGYOUR_MINIO_HOSTNAME }}"` threaded from
// config settings.yml env_vars.
var envInterpolateRe = regexp.MustCompile(`{{\s*env:([^}\s]+)\s*}}`)

// interpolateEnv expands `{{ env:KEY }}` in a config value, resolving each key
// from the host's settings.yml env_vars first and the process environment
// second. settings.yml is the only source that carries the BRINGYOUR_* values
// into this container: warpctl emits `--envvar=` for services.yml env_vars
// only, so the per-host settings env_vars never reach the process
// environment. (The server binary reads the same values off the process
// environment because server env.go loads settings env_vars with os.Setenv at
// init; this front has no equivalent step, so it must read them directly --
// the postgres and redis hostnames in renderGrafanaConfig already do.) A
// referenced but unset key panics: writing a loki/mimir config with a literal
// template as its s3 endpoint would fail far less legibly at runtime.
func interpolateEnv(value string, envVars map[string]string) string {
	return envInterpolateRe.ReplaceAllStringFunc(value, func(match string) string {
		key := envInterpolateRe.FindStringSubmatch(match)[1]
		envValue := envVars[key]
		if envValue == "" {
			envValue = os.Getenv(key)
		}
		if envValue == "" {
			panic(fmt.Errorf("missing env var %s for grafana.yml value %q", key, value))
		}
		return envValue
	})
}

func resolveMinioEndpoint(hostSettings *HostSettings, grafanaConfig *GrafanaConfig) (string, int) {
	minio := grafanaConfig.Minio
	if minio == nil {
		panic(errors.New("grafana.yml must have a minio section."))
	}
	// expand `{{ env:... }}` then route the minio hostname over the host
	// lan. A raw ip value (the current settings convention) is not a routes
	// key and passes through unchanged.
	minioHostname := interpolateEnv(minio.Hostname, hostSettings.EnvVars)
	minioIp := minioHostname
	if routeIp, ok := hostSettings.Routes[minioHostname]; ok {
		minioIp = routeIp
	}
	// the callers format the endpoint as host:port; a bare ipv6 literal
	// must be bracketed to survive that
	if strings.Contains(minioIp, ":") && !strings.HasPrefix(minioIp, "[") {
		minioIp = "[" + minioIp + "]"
	}
	minioPort := minio.Port
	if minioPort == 0 {
		minioPort = defaultMinioPort
	}
	return minioIp, minioPort
}

// ringJoinMembers seeds a memberlist (the Loki and Mimir rings, the grafana
// alertmanagers' cluster) with only the hosts in the placement supplied by
// warpctl, resolved to their route-network addresses, as host:port with an
// IPv6 address bracketed. Seeding every routed host instead pulls in
// pg/minio/subtensor/offline hosts, which run no gossip listener: memberlist
// tolerates the dead seeds but retries them every rejoin_interval, producing a
// steady "Push/Pull with <ip> failed: connection refused" drip. A host with no
// route entry is skipped.
func ringJoinMembers(hostSettings *HostSettings, ringHosts []string, gossipPort int) []string {
	joinMembers := []string{}
	for _, host := range ringHosts {
		peerIp, ok := hostSettings.Routes[host]
		if !ok {
			// services.yml names hosts by fqdn; settings.yml routes use the
			// short host name
			shortHost, _, _ := strings.Cut(host, ".")
			peerIp, ok = hostSettings.Routes[shortHost]
		}
		if ok {
			joinMembers = append(joinMembers, net.JoinHostPort(peerIp, strconv.Itoa(gossipPort)))
		}
	}
	if len(joinMembers) == 0 {
		// an empty seed list silently strands a solo-restarted host outside the
		// gossip mesh (it can only be bridged in by a deploy overlap). memberlist
		// tolerates dead seeds, so degrade to every routed host instead.
		warp.Err.Printf("Ring join members resolved empty; falling back to all routed hosts\n")
		for _, peerIp := range hostSettings.Routes {
			joinMembers = append(joinMembers, net.JoinHostPort(peerIp, strconv.Itoa(gossipPort)))
		}
	}
	slices.Sort(joinMembers)
	return joinMembers
}

// ringAllowedIps converts the configured placement into a strict peer source
// allowlist. Missing and malformed routes fail closed rather than widening it.
func ringAllowedIps(hostSettings *HostSettings, ringHosts []string) (map[netip.Addr]bool, error) {
	allowedIps := map[netip.Addr]bool{}
	for _, ringHost := range ringHosts {
		ringIp, ok := hostSettings.Routes[ringHost]
		if !ok {
			shortHost, _, _ := strings.Cut(ringHost, ".")
			ringIp, ok = hostSettings.Routes[shortHost]
		}
		if !ok {
			return nil, fmt.Errorf("ring host %q has no route", ringHost)
		}
		parsedIp, err := netip.ParseAddr(ringIp)
		if err != nil {
			return nil, fmt.Errorf("ring host %q route %q: %w", ringHost, ringIp, err)
		}
		allowedIps[parsedIp.Unmap()] = true
	}
	return allowedIps, nil
}

// startRingReusePortProxy binds only the exact route address and forwards only
// allowlisted ring peers to the child's listener unique to this container:
// on loopback for loki and mimir, on the route address for the grafana
// alertmanager (renderUnifiedAlertingSection).
func startRingReusePortProxy(event *warp.Event, lanIp string, allowedIps map[netip.Addr]bool, externalPort int, backendAddr string, gossip bool) {
	listenAddr := net.JoinHostPort(lanIp, fmt.Sprintf("%d", externalPort))
	go serveRingTcpProxy(event, listenAddr, backendAddr, allowedIps)
	if gossip {
		go serveRingUdpProxy(event, listenAddr, backendAddr, allowedIps)
	}
}

// ringRemoteAllowed checks the parsed source address without trusting a
// hostname or a proxy-supplied identity.
func ringRemoteAllowed(remoteAddr net.Addr, allowedIps map[netip.Addr]bool) bool {
	remoteHost, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		return false
	}
	remoteIp, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return false
	}
	return allowedIps[remoteIp.Unmap()]
}

// serveRingTcpProxy retries reuseport binds during deployment overlap and caps
// concurrent sessions before dialing any child backend.
func serveRingTcpProxy(event *warp.Event, listenAddr string, backendAddr string, allowedIps map[netip.Addr]bool) {
	sessionLimiter := newRingSessionLimiter(maxRingTcpSessions)
	for !event.IsSet() {
		listener, err := warp.ListenReusePort(listenAddr)
		if err != nil {
			warp.Err.Printf("Ring tcp reuseport %s bind pending (%s); retrying\n", listenAddr, err)
			event.WaitForSet(2 * time.Second)
			continue
		}
		warp.Err.Printf("Ring tcp reuseport %s -> %s\n", listenAddr, backendAddr)
		go func() {
			<-event.Ctx.Done()
			listener.Close()
		}()
		for {
			client, err := listener.Accept()
			if err != nil {
				break
			}
			if !ringRemoteAllowed(client.RemoteAddr(), allowedIps) {
				client.Close()
				continue
			}
			if sessionLimiter.tryAcquire() {
				go func() {
					defer sessionLimiter.release()
					proxyRingTcp(client, backendAddr)
				}()
			} else {
				client.Close()
			}
		}
		listener.Close()
		event.WaitForSet(1 * time.Second)
	}
}

// serveRingUdpProxy retries deployment-overlap binds without busy-spinning.
func serveRingUdpProxy(event *warp.Event, listenAddr string, backendAddr string, allowedIps map[netip.Addr]bool) {
	for !event.IsSet() {
		if err := proxyRingUdp(event, listenAddr, backendAddr, allowedIps); err != nil {
			warp.Err.Printf("Ring udp reuseport %s bind pending (%s); retrying\n", listenAddr, err)
			event.WaitForSet(2 * time.Second)
		}
	}
}

// copyRingTcp deliberately has no read deadline. Loki and Mimir use long-lived
// HTTP/2/gRPC streams that may carry no application bytes for minutes; treating
// that valid idle period as a dead session closes every backend tail stream on
// a 60-second grid and creates observation gaps. TCP keepalive on both sockets
// detects dead peers. Keep only a bounded write deadline so a destination that
// stops consuming cannot retain a proxy slot forever.
func copyRingTcp(destination net.Conn, source net.Conn) {
	buffer := make([]byte, 32*1024)
	for {
		readSize, err := source.Read(buffer)
		if readSize != 0 {
			destination.SetWriteDeadline(time.Now().Add(ringTcpWriteTimeout))
			if _, writeErr := destination.Write(buffer[:readSize]); writeErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

type ringTcpKeepAliveConn interface {
	SetKeepAlive(bool) error
	SetKeepAlivePeriod(time.Duration) error
}

func enableRingTcpKeepAlive(connection net.Conn) {
	if tcpConnection, ok := connection.(ringTcpKeepAliveConn); ok {
		_ = tcpConnection.SetKeepAlive(true)
		_ = tcpConnection.SetKeepAlivePeriod(ringTcpKeepAlivePeriod)
	}
}

// proxyRingTcp owns both endpoints until either bounded copy direction ends.
func proxyRingTcp(client net.Conn, backendAddr string) {
	enableRingTcpKeepAlive(client)
	defer client.Close()
	backend, err := net.Dial("tcp", backendAddr)
	if err != nil {
		return
	}
	enableRingTcpKeepAlive(backend)
	defer backend.Close()
	done := make(chan struct{}, 2)
	go func() { copyRingTcp(backend, client); done <- struct{}{} }()
	go func() { copyRingTcp(client, backend); done <- struct{}{} }()
	<-done
}

// proxyRingUdp relays memberlist gossip datagrams between the route-net
// reuseport socket and loopback. It applies source, session, rate, and idle
// bounds before allocating or retaining per-client backend sockets.
func proxyRingUdp(event *warp.Event, listenAddr string, backendAddr string, allowedIps map[netip.Addr]bool) error {
	packetConn, err := warp.ListenReusePortPacket(listenAddr)
	if err != nil {
		return err
	}
	warp.Err.Printf("Ring udp reuseport %s -> %s\n", listenAddr, backendAddr)
	go func() {
		<-event.Ctx.Done()
		packetConn.Close()
	}()
	backendUdpAddr, err := net.ResolveUDPAddr("udp", backendAddr)
	if err != nil {
		packetConn.Close()
		return err
	}

	type udpSession struct {
		backend *net.UDPConn
	}
	sessions := map[string]*udpSession{}
	rates := map[netip.Addr]*ringDatagramRate{}
	var stateLock sync.Mutex

	buf := make([]byte, 64*1024)
	for {
		n, clientAddr, err := packetConn.ReadFrom(buf)
		if err != nil {
			return err
		}
		if !ringRemoteAllowed(clientAddr, allowedIps) {
			continue
		}
		remoteHost, _, err := net.SplitHostPort(clientAddr.String())
		if err != nil {
			continue
		}
		clientIp, err := netip.ParseAddr(remoteHost)
		if err != nil {
			continue
		}
		clientIp = clientIp.Unmap()
		key := clientAddr.String()
		var session *udpSession
		allowed := func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			now := time.Now()
			rate := rates[clientIp]
			if rate == nil {
				rate = &ringDatagramRate{}
				rates[clientIp] = rate
			}
			if !rate.allow(now, maxRingUdpDatagramsPerSecond) {
				return false
			}
			session = sessions[key]
			if session == nil && !ringUdpSessionAvailable(len(sessions)) {
				return false
			}
			return true
		}()
		if !allowed {
			continue
		}
		if session == nil {
			backend, dialErr := net.DialUDP("udp", nil, backendUdpAddr)
			if dialErr != nil {
				continue
			}
			newSession := &udpSession{backend: backend}
			inserted := func() bool {
				stateLock.Lock()
				defer stateLock.Unlock()
				if sessions[key] != nil || !ringUdpSessionAvailable(len(sessions)) {
					return false
				}
				sessions[key] = newSession
				return true
			}()
			if !inserted {
				backend.Close()
				continue
			}
			session = newSession
			go func() {
				replyBuf := make([]byte, 64*1024)
				for {
					session.backend.SetReadDeadline(time.Now().Add(ringUdpIdleTimeout))
					replyN, readErr := session.backend.Read(replyBuf)
					if readErr != nil {
						func() {
							stateLock.Lock()
							defer stateLock.Unlock()
							if sessions[key] == session {
								delete(sessions, key)
							}
						}()
						session.backend.Close()
						return
					}
					packetConn.WriteTo(replyBuf[:replyN], clientAddr)
				}
			}()
		}
		session.backend.SetWriteDeadline(time.Now().Add(ringUdpIdleTimeout))
		session.backend.Write(buf[:n])
	}
}

func renderLokiConfig(host string, lanIp string, lokiHttpPort int, hostSettings *HostSettings, ringHosts []string, grafanaConfig *GrafanaConfig) (string, ringProxyPorts) {
	// The ring ports are the four named constants (the role->port map); they are
	// NOT configurable via grafana.yml. services.yml declares them so warp
	// allocates a unique-per-deploy internal port, and requireServiceHostPort
	// fails hard if a ring port is missing from WARP_PORTS -- no silent default.
	// The front binds the external port on the route net with SO_REUSEPORT; loki
	// listens on the internal port and advertises the external port to the ring.
	grpcPort := defaultGrpcPort
	gossipPort := defaultGossipPort
	grpcListenPort := requireServiceHostPort(grpcPort)
	gossipBindPort := requireServiceHostPort(gossipPort)

	lokiConfigYaml, err := yaml.Marshal(lokiChildConfig(host, lanIp, lokiHttpPort, grpcListenPort, gossipBindPort, hostSettings, ringHosts, grafanaConfig))
	if err != nil {
		panic(err)
	}
	lokiConfigPath := filepath.Join(runDir, "loki.yml")
	writeFile(lokiConfigPath, string(lokiConfigYaml), 0600)

	if err := os.MkdirAll("/var/lib/loki", 0755); err != nil {
		panic(err)
	}

	return lokiConfigPath, ringProxyPorts{
		grpcExternal:   grpcPort,
		grpcInternal:   grpcListenPort,
		gossipExternal: gossipPort,
		gossipInternal: gossipBindPort,
	}
}

// lokiChildConfig is the complete document renderLokiConfig writes.
func lokiChildConfig(host string, lanIp string, lokiHttpPort int, grpcListenPort int, gossipBindPort int, hostSettings *HostSettings, ringHosts []string, grafanaConfig *GrafanaConfig) map[string]any {
	lokiSettings := grafanaConfig.Loki
	if lokiSettings == nil {
		lokiSettings = &LokiConfig{}
	}
	grpcPort := defaultGrpcPort
	gossipPort := defaultGossipPort
	replicationFactor := lokiSettings.ReplicationFactor
	if replicationFactor == 0 {
		replicationFactor = defaultReplicationFactor
	}
	retention := configuredLokiRetention(grafanaConfig)

	minio := grafanaConfig.Minio
	minioIp, minioPort := resolveMinioEndpoint(hostSettings, grafanaConfig)
	minioBucket := minio.Bucket
	if minioBucket == "" {
		minioBucket = "loki"
	}

	joinMembers := ringJoinMembers(hostSettings, ringHosts, gossipPort)

	lokiConfig := map[string]any{
		"auth_enabled": false,
		"server": map[string]any{
			// Only the authenticated Go front reaches child HTTP listeners.
			"http_listen_address": childListenAddress,
			"http_listen_port":    lokiHttpPort,
			// Ring peers use the source-allowlisted route-network front; the child
			// backend remains private to the container network namespace.
			"grpc_listen_address": childListenAddress,
			"grpc_listen_port":    grpcListenPort,
		},
		"common": map[string]any{
			"path_prefix":        "/var/lib/loki",
			"replication_factor": replicationFactor,
			"storage": map[string]any{
				"s3": map[string]any{
					"endpoint":          fmt.Sprintf("http://%s:%d", minioIp, minioPort),
					"bucketnames":       minioBucket,
					"access_key_id":     minio.AccessKey,
					"secret_access_key": minio.SecretKey,
					"s3forcepathstyle":  true,
				},
			},
			"ring": map[string]any{
				"instance_addr": lanIp,
				// advertise the stable external grpc port; we listen on the
				// internal port (server.grpc_listen_port) behind the lb
				"instance_port": grpcPort,
				"kvstore": map[string]any{
					"store": "memberlist",
				},
			},
		},
		"memberlist": map[string]any{
			"node_name":      host,
			"cluster_label":  fmt.Sprintf("%s-loki", os.Getenv("WARP_ENV")),
			"bind_addr":      []string{childListenAddress},
			"bind_port":      gossipBindPort,
			"advertise_addr": lanIp,
			"advertise_port": gossipPort,
			"join_members":   joinMembers,
			// the first instance to boot forms the cluster alone,
			// and periodic rejoin merges any startup race
			"abort_if_cluster_join_fails": false,
			"rejoin_interval":             "1m",
		},
		"ingester": map[string]any{
			"wal": map[string]any{
				// the wal dir does not survive redeploys, so flush all chunks to
				// minio on clean stop and rely on the replication factor for
				// unclean stops. flush_on_shutdown is a field of the WAL config
				// (loki 3.7 ingester.wal); placing it directly under `ingester`
				// ingester.Config").
				"flush_on_shutdown": true,
			},
			"autoforget_unhealthy": true,
		},
		// The orphan chunk sweeper on edge-5 (xops
		// files/minio/loki-orphan-sweep.py) reads the bucket by this layout:
		// a chunk is listed only in the index_<day number> tables of the 24h
		// periods it spans, so a chunk older than the retention whose periods
		// have no table is in no index, and it deletes it. Change the sweeper
		// before this (TestLokiIndexLayoutIsTheOrphanSweepers).
		"schema_config": map[string]any{
			"configs": []any{
				map[string]any{
					"from":         "2026-07-01",
					"store":        "tsdb",
					"object_store": "s3",
					"schema":       "v13",
					"index": map[string]any{
						"prefix": "index_",
						"period": "24h",
					},
				},
			},
		},
		"compactor": map[string]any{
			"working_directory":    "/var/lib/loki/compactor",
			"retention_enabled":    true,
			"delete_request_store": "s3",
			// Retention removes expired chunks from the index at once and marks
			// them for the sweeper, which deletes them retention_delete_delay
			// (2h) later. The marks are the only record of those chunks. Loki
			// keeps them in working_directory unless this prefix is set, and
			// that directory dies with the container: every redeploy, and
			// every move of the compactor ring's leader, dropped the pending
			// marks, and their chunks stayed in minio unindexed. In the loki
			// bucket on 2026-11-06, 46% of the chunk bytes in a 1/16 sample
			// ended before the oldest index table, back to 07-19 under 168h
			// retention. In the bucket the marks outlive the container, and
			// whichever instance leads next sweeps them. A compactor that
			// starts with local marks copies them here first (Loki 3.7.3
			// compactor.go init).
			"deletion_marker_object_store_prefix": lokiDeletionMarkerPrefix,
		},
		"limits_config": map[string]any{
			"retention_period": retention,
			// the defaults 429 on deploy restart bursts
			"ingestion_rate_mb":           16,
			"ingestion_burst_size_mb":     32,
			"per_stream_rate_limit":       "5MB",
			"per_stream_rate_limit_burst": "20MB",
			"max_global_streams_per_user": 10000,
			// allow `warpctl logs` to page with large limits
			"max_entries_limit_per_query": 20000,
			// the monitor holds a standing tail per service (9), so the
			// default 10 leaves no headroom for human `warpctl logs -f`
			// plus reconnect churn
			"max_concurrent_tail_requests": 64,
			"reject_old_samples":           true,
			"reject_old_samples_max_age":   "168h",
			"query_timeout":                "2m",
		},
		"analytics": map[string]any{
			"reporting_enabled": false,
		},
		// the query-frontend and query-scheduler must advertise the EXTERNAL ring
		// grpc port (front-proxied), not their internal grpc_listen_port (the
		// default). internal ports are local-only -- firewalled cross-host -- so a
		// remote querier can't reach a frontend/scheduler advertised on the
		// internal port; the healthcheck times out and that host reads only its
		// local ingester (empty on the no-lb proxy hosts, which run no
		// log-producing services). 6490 is reachable from every host via the front
		// SO_REUSEPORT proxy, exactly like the ingester ring above.
		"frontend": map[string]any{
			// NOTE the yaml keys are address/port even though the flags are
			// -frontend.instance-addr / -frontend.instance-port
			"address": lanIp,
			"port":    grpcPort,
		},
		// loki calls this block scheduler_ring (mimir calls it ring)
		"query_scheduler": map[string]any{
			"scheduler_ring": map[string]any{
				"instance_addr": lanIp,
				"instance_port": grpcPort,
				// pin memberlist like the other rings (loki's default ring
				// kvstore is consul, which we don't run)
				"kvstore": map[string]any{
					"store": "memberlist",
				},
			},
		},
	}
	enableLogsDrilldownLokiFeatures(lokiConfig)
	return lokiConfig
}

// configuredLokiRetention is shared by Loki and Logs Drilldown so the UI does
// not offer time ranges that Loki has already expired.
func configuredLokiRetention(grafanaConfig *GrafanaConfig) string {
	if grafanaConfig != nil && grafanaConfig.Loki != nil && grafanaConfig.Loki.Retention != "" {
		return grafanaConfig.Loki.Retention
	}
	return defaultRetention
}

// enableLogsDrilldownLokiFeatures turns on the Loki APIs and ingestion metadata
// used by Grafana Logs Drilldown. Keep this explicit: relying on changing Loki
// defaults can leave the UI installed but unable to list volumes, levels, or
// patterns after an upgrade.
func enableLogsDrilldownLokiFeatures(lokiConfig map[string]any) {
	limitsConfig, ok := lokiConfig["limits_config"].(map[string]any)
	if !ok {
		panic(errors.New("loki config must have limits_config before enabling Logs Drilldown"))
	}
	limitsConfig["allow_structured_metadata"] = true
	limitsConfig["volume_enabled"] = true
	limitsConfig["discover_log_levels"] = true
	limitsConfig["discover_service_name"] = []string{"service"}
	lokiConfig["pattern_ingester"] = map[string]any{
		"enabled": true,
	}
}

func mimirFrontendConfig(lanIp string, grpcPort int) map[string]any {
	return map[string]any{
		// The single-binary fleet evaluates roughly 170 short alert-rule queries
		// each minute. Mimir's default query-frontend statistics emit one info
		// record for every request. Metrics retain query health, so disable this
		// per-request diagnostic stream instead of raising Loki's bounded queues
		// or changing alert evaluation cadence. Mimir 3.1.1's streaming evaluator
		// has a separate unconditional info record; mimirServerConfig suppresses
		// that at the component's source.
		"query_stats_enabled": false,
		// NOTE the yaml keys are address/port even though the flags are
		// -frontend.instance-addr / -frontend.instance-port.
		"address": lanIp,
		"port":    grpcPort,
	}
}

func mimirServerConfig(mimirHttpPort int, grpcListenPort int) map[string]any {
	return map[string]any{
		// Mimir 3.1.1's streaming PromQL evaluator logs `evaluation stats` at
		// info for every evaluation, independent of frontend.query_stats_enabled.
		// The six single-binary replicas turned the alert-rule workload into
		// hundreds of self-ingested Loki records per minute and overloaded the
		// bounded live-tail path. Keep warnings and errors (plus the complete
		// metrics surface) while dropping component-wide routine info at source.
		"log_level":           "warn",
		"http_listen_address": childListenAddress,
		"http_listen_port":    mimirHttpPort,
		"grpc_listen_address": childListenAddress,
		"grpc_listen_port":    grpcListenPort,
	}
}

// mimirQuerierConfig sends every query to the store-gateways as well as to the
// ingesters. Mimir's 12h query_store_after default assumes that an ingester
// keeps its TSDB head across a restart: it reads the last 12 hours from the
// ingesters alone and clamps every store-gateway request to now-12h. A grafana
// deploy replaces every ingester within one polling window, and each new one
// starts with an empty head in a fresh container. The head that the old
// generation flushed to MinIO on shutdown (mimirTSDBConfig) then stayed
// unreadable until it was 12 hours old. After the 2026-10-13 06:01Z deploy,
// every host returned nothing between now-12h and the restart, although the
// bucket held a block for every hour of that window. Zero queries the store for
// every range.
func mimirQuerierConfig() map[string]any {
	return map[string]any{
		"query_store_after": "0s",
	}
}

func mimirBucketStoreConfig() map[string]any {
	return map[string]any{
		"sync_dir": "/var/lib/mimir/tsdb-sync",
		// Every replica runs both a querier and a store-gateway, and both
		// refresh the bucket index at this interval. With Mimir's 15-minute
		// default plus independent jitter, a querier that had loaded a new
		// bucket index sent that version to store-gateways still carrying the
		// previous generation. Each affected query then emitted the same
		// warning (an observed 882-second gap) and prolonged incomplete block
		// discovery.
		//
		// It also sets how long a new block may go unserved. The querier
		// fails a query that touches a block uploaded more than 3 ×
		// sync_interval ago unless a store-gateway serves it (Mimir 3.1.1
		// blocks_consistency_checker.go), and a store-gateway serves a block
		// only after the compactor's next cleanup lists it in the bucket index
		// (mimirCompactorConfig) and its own next sync reads that index. At 1m,
		// that grace (3 minutes) was shorter than the 5-minute cleanup, so the
		// queries of a querier that reloaded the index before the
		// store-gateways synced it failed with
		// err-mimir-store-consistency-check-failed. Ingesters ship a block
		// every two hours, and on 2026-12-17 at 05:04:50Z, 29 alert rules went
		// to Error on the blocks shipped at 05:00 (172 rule errors from 12-14
		// to 12-17). At 2m with the 2-minute cleanup, a store-gateway serves a
		// new block within 2.2 + 2.4 minutes of its upload, inside the
		// 6-minute grace, and both copies of the index still converge within
		// a few minutes (TestMimirStoreGatewaysServeANewBlockBeforeQueriersRequireIt).
		"sync_interval": "2m",
		// Load every block that a querier can ask for. Mimir's 10h default skips
		// young, uncompacted blocks because its 12h query_store_after default
		// never reads them. With the store queried for every range
		// (mimirQuerierConfig), the default would skip the blocks that the
		// replaced ingesters flushed. The querier's consistency check would then
		// fail every query that touches one of those blocks.
		"ignore_blocks_within": "0s",
	}
}

func mimirTSDBConfig() map[string]any {
	return map[string]any{
		// The deploy deliberately leaves the Mimir data directory ephemeral so
		// overlapping generations never write the same WAL/TSDB: warpctl starts
		// the new container before it drains the old one, and Mimir opens each
		// tenant TSDB without a lock file. Mimir's false default assumes that an
		// incomplete head will be reused after restart; with an ephemeral
		// directory that instead discards every sample not yet uploaded to object
		// storage. Flush the partial head during the bounded clean shutdown before
		// the old container is removed. The queriers read those blocks through
		// the store-gateways (mimirQuerierConfig).
		"dir":                      "/var/lib/mimir/tsdb",
		"flush_blocks_on_shutdown": true,
	}
}

// mimirCompactorConfig also sets how often the compactor updates the bucket
// index, which queriers and store-gateways use to discover blocks. In a deploy,
// the new compactor's first update can run before the old ingesters finish
// their shutdown flush. With Mimir's 15m default, the flushed blocks then
// stayed unreadable for up to 16.5 minutes after the deploy (10% jitter). One
// tenant with about 150 index entries keeps a 2-minute update cheap: two
// listings, the new blocks' meta.json and one small index write.
//
// The update must also list a new block well inside the querier's
// consistency grace (3 × the bucket store's sync_interval, see
// mimirBucketStoreConfig). At 5m it could list the block only after the
// 3-minute grace had passed, and queries failed until the store-gateways
// synced it.
//
// It also bounds the compactor's transfers to object storage, which Mimir
// cannot rate-limit. With Mimir's defaults a job downloads up to 8 source
// blocks at once and uploads up to 8 segment files beside the index, each file
// with 4 parts in flight. The nightly 24h job (two 12h blocks into one 14.6 GB
// block) then wrote to edge-5's MinIO at about 9 Gb/s for 13 s with 36 part
// uploads in flight. From crisp, each night from 2026-12-10 to 12-12, that
// congested the LAN for about 15 s and failed 200-740 Redis dials a minute.
// One source block and one segment file at a time (with
// compactor_max_per_block_upload_concurrency in mimirLimitsConfig) leave one
// GET stream and at most 8 part uploads. The fleet compacts for about 16
// minutes a day in hourly runs, so slower transfers build no backlog.
func mimirCompactorConfig(lanIp string, grpcPort int) map[string]any {
	return map[string]any{
		"data_dir":         "/var/lib/mimir/compactor",
		"cleanup_interval": "2m",
		// one source block at a time
		"block_sync_concurrency": 1,
		"sharding_ring": map[string]any{
			"instance_addr": lanIp,
			"instance_port": grpcPort,
		},
	}
}

// The ruler reads its rule groups from the local rule store, the recording
// rules this image carries (writeMimirRecordingRules), instead of from the
// bucket: they change only with a deploy, as the alert rules do, and nothing
// writes rules through the ruler API. In the store each directory is a tenant
// and each file a namespace; without multitenancy the tenant is Mimir's
// no-auth tenant.
const mimirRulesDir = runDir + "/mimir-rules"
const mimirNoAuthTenant = "anonymous"

func mimirRulerStorageConfig() map[string]any {
	return map[string]any{
		"backend": "local",
		"local": map[string]any{
			"directory": mimirRulesDir,
		},
	}
}

// mimirRulerConfig evaluates every rule group each minute, on one ruler: the
// ring gives each group to one replica.
//
// The ruler stages rule files on local disk at rule_path, which defaults to
// the RELATIVE ./data-ruler/ -- the working directory is "/" (the image sets
// no WORKDIR), so the default is unwritable to the unprivileged runtime uid and
// mimir's startup sanity-check fails the whole process: "ruler: failed to
// access directory ./data-ruler/: open .check: permission denied". That took
// every mimir down on 2026-08-11. It was latent for as long as the container
// still ran as root and only surfaced when the bundle moved to USER 65532. Pin
// it under /var/lib/mimir like every other directory here -- the image chowns
// that tree to the runtime uid.
//
// The ring advertises the external ring grpc port like the other rings. The
// default is the internal grpc_listen_port on the detected address, where
// nothing listens (the child binds loopback), so a ruler could not reach the
// others and every rules API read failed: "unable to retrieve rules from
// ruler ...: connection refused".
func mimirRulerConfig(lanIp string, grpcPort int) map[string]any {
	return map[string]any{
		"rule_path":           "/var/lib/mimir/ruler",
		"evaluation_interval": "1m",
		"ring": map[string]any{
			"instance_addr": lanIp,
			"instance_port": grpcPort,
		},
	}
}

// writeMimirRecordingRules stages the embedded recording rules in the ruler's
// local rule store under rulesDir, one namespace per file.
func writeMimirRecordingRules(rulesDir string) error {
	tenantDir := filepath.Join(rulesDir, mimirNoAuthTenant)
	if err := os.MkdirAll(tenantDir, 0755); err != nil {
		return err
	}
	entries, err := recordingFs.ReadDir("recording")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		rulesYaml, err := recordingFs.ReadFile(fmt.Sprintf("recording/%s", entry.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tenantDir, entry.Name()), rulesYaml, 0644); err != nil {
			return err
		}
	}
	return nil
}

func mimirLimitsConfig(settings *MimirConfig) map[string]any {
	if settings == nil {
		settings = &MimirConfig{}
	}
	retention := settings.Retention
	if retention == "" {
		retention = defaultMimirRetention
	}
	limits := map[string]any{
		// retention is enforced by the compactor
		"compactor_blocks_retention_period": retention,
		// one segment file of a compacted block at a time; see
		// mimirCompactorConfig
		"compactor_max_per_block_upload_concurrency": 1,
	}
	if settings.MaxGlobalSeriesPerUser != nil {
		if *settings.MaxGlobalSeriesPerUser < 0 {
			panic(errors.New("mimir.max_global_series_per_user must be non-negative"))
		}
		limits["max_global_series_per_user"] = *settings.MaxGlobalSeriesPerUser
	}
	if settings.IngestionRate != nil {
		// zero admits nothing after the first burst and infinity disables the
		// limit; neither is a deliberate rate
		rate := *settings.IngestionRate
		if !(0 < rate) || math.IsInf(rate, 0) {
			panic(errors.New("mimir.ingestion_rate must be a positive finite number"))
		}
		limits["ingestion_rate"] = rate
	}
	if settings.IngestionBurstSize != nil {
		if *settings.IngestionBurstSize <= 0 {
			panic(errors.New("mimir.ingestion_burst_size must be positive"))
		}
		limits["ingestion_burst_size"] = *settings.IngestionBurstSize
	}
	// Mimir divides the rate among the healthy distributors but applies the
	// burst whole on each, and its own burst factor must be at least 1, so a
	// burst below the tenant rate is never deliberate. Compare the values the
	// children will run with: raising only the rate past Mimir's default burst
	// fails here instead of starting children with an inconsistent bucket.
	effectiveRate := float64(defaultMimirIngestionRate)
	if settings.IngestionRate != nil {
		effectiveRate = *settings.IngestionRate
	}
	effectiveBurst := defaultMimirIngestionBurstSize
	if settings.IngestionBurstSize != nil {
		effectiveBurst = *settings.IngestionBurstSize
	}
	if float64(effectiveBurst) < effectiveRate {
		panic(errors.New("mimir.ingestion_burst_size must be at least mimir.ingestion_rate"))
	}
	return limits
}

// mimirConfig builds the Mimir child configuration document. The child listens
// on the warp-allocated internal ring ports and advertises the fixed external
// ports that the front proxies (see renderLokiConfig).
func mimirConfig(host string, lanIp string, mimirHttpPort int, grpcListenPort int, gossipBindPort int, hostSettings *HostSettings, ringHosts []string, grafanaConfig *GrafanaConfig) map[string]any {
	mimirSettings := grafanaConfig.Mimir
	if mimirSettings == nil {
		mimirSettings = &MimirConfig{}
	}
	grpcPort := defaultMimirGrpcPort
	gossipPort := defaultMimirGossipPort
	replicationFactor := mimirSettings.ReplicationFactor
	if replicationFactor == 0 {
		replicationFactor = defaultReplicationFactor
	}

	minioIp, minioPort := resolveMinioEndpoint(hostSettings, grafanaConfig)
	minioBucket := mimirSettings.Bucket
	if minioBucket == "" {
		minioBucket = "mimir"
	}

	joinMembers := ringJoinMembers(hostSettings, ringHosts, gossipPort)

	return map[string]any{
		"target":               "all",
		"multitenancy_enabled": false,
		"usage_stats": map[string]any{
			"enabled": false,
		},
		// Only the authenticated Go front reaches child HTTP listeners.
		"server": mimirServerConfig(mimirHttpPort, grpcListenPort),
		"common": map[string]any{
			"storage": map[string]any{
				"backend": "s3",
				"s3": map[string]any{
					"endpoint":          fmt.Sprintf("%s:%d", minioIp, minioPort),
					"bucket_name":       minioBucket,
					"access_key_id":     grafanaConfig.Minio.AccessKey,
					"secret_access_key": grafanaConfig.Minio.SecretKey,
					"insecure":          true,
				},
			},
		},
		"memberlist": map[string]any{
			"node_name":      host,
			"cluster_label":  fmt.Sprintf("%s-mimir", os.Getenv("WARP_ENV")),
			"bind_addr":      []string{childListenAddress},
			"bind_port":      gossipBindPort,
			"advertise_addr": lanIp,
			"advertise_port": gossipPort,
			"join_members":   joinMembers,
			// the first instance to boot forms the cluster alone,
			// and periodic rejoin merges any startup race
			"abort_if_cluster_join_fails": false,
			"rejoin_interval":             "1m",
		},
		"ingester": map[string]any{
			"ring": map[string]any{
				"replication_factor": replicationFactor,
				"instance_addr":      lanIp,
				"instance_port":      grpcPort,
				"kvstore": map[string]any{
					"store": "memberlist",
				},
			},
		},
		"distributor": map[string]any{
			"ring": map[string]any{
				"instance_addr": lanIp,
				"instance_port": grpcPort,
			},
		},
		"store_gateway": map[string]any{
			"sharding_ring": map[string]any{
				"replication_factor": replicationFactor,
				"instance_addr":      lanIp,
				"instance_port":      grpcPort,
			},
		},
		"compactor": mimirCompactorConfig(lanIp, grpcPort),
		"querier":   mimirQuerierConfig(),
		"blocks_storage": map[string]any{
			"storage_prefix": "blocks",
			"tsdb":           mimirTSDBConfig(),
			"bucket_store":   mimirBucketStoreConfig(),
		},
		"ruler_storage": mimirRulerStorageConfig(),
		"ruler":         mimirRulerConfig(lanIp, grpcPort),
		"activity_tracker": map[string]any{
			"filepath": "/var/lib/mimir/metrics-activity.log",
		},
		"limits": mimirLimitsConfig(mimirSettings),
		// advertise the EXTERNAL ring grpc port for the query-frontend and
		// query-scheduler too (see the matching note in renderLokiConfig): the
		// default is the internal grpc_listen_port, which is local-only and
		// firewalled cross-host, so remote queriers can't reach it. 6491 is
		// front-proxied and reachable from every host, like the rings above.
		"frontend": mimirFrontendConfig(lanIp, grpcPort),
		"query_scheduler": map[string]any{
			"ring": map[string]any{
				"instance_addr": lanIp,
				"instance_port": grpcPort,
				// pin memberlist like the other rings (loki's default ring
				// kvstore is consul, which we don't run)
				"kvstore": map[string]any{
					"store": "memberlist",
				},
			},
		},
	}
}

func renderMimirConfig(host string, lanIp string, mimirHttpPort int, hostSettings *HostSettings, ringHosts []string, grafanaConfig *GrafanaConfig) (string, ringProxyPorts) {
	// see renderLokiConfig: ring ports are the named constants, declared in
	// services.yml, validated against WARP_PORTS (no silent default).
	grpcPort := defaultMimirGrpcPort
	gossipPort := defaultMimirGossipPort
	grpcListenPort := requireServiceHostPort(grpcPort)
	gossipBindPort := requireServiceHostPort(gossipPort)

	mimirConfigYaml, err := yaml.Marshal(mimirConfig(host, lanIp, mimirHttpPort, grpcListenPort, gossipBindPort, hostSettings, ringHosts, grafanaConfig))
	if err != nil {
		panic(err)
	}
	mimirConfigPath := filepath.Join(runDir, "mimir.yml")
	writeFile(mimirConfigPath, string(mimirConfigYaml), 0600)

	if err := os.MkdirAll("/var/lib/mimir", 0755); err != nil {
		panic(err)
	}
	if err := writeMimirRecordingRules(mimirRulesDir); err != nil {
		panic(err)
	}

	return mimirConfigPath, ringProxyPorts{
		grpcExternal:   grpcPort,
		grpcInternal:   grpcListenPort,
		gossipExternal: gossipPort,
		gossipInternal: gossipBindPort,
	}
}

// renderDatasourcesYaml builds the provisioned grafana datasources, which
// address the front's stable local publish port and NOT the loki/mimir child
// ports. Grafana state lives in the shared env postgres and file provisioning
// upserts by uid, so every host writes these same two rows and the host that
// starts last wins for the whole fleet. The child ports are warp allocated per
// deploy (WARP_PORTS), so they differ between hosts and across redeploys: a
// child port written here resolves only on the host that happened to write it
// and is a dead port everywhere else -- "connection refused", which grafana
// renders as an empty panel with no hint that the port is the problem. The
// local publish port is fixed by grafana.yml, so it is identical on every host
// and every deploy and the shared rows stay correct fleet-wide. The loopback
// publisher serves the matching read routes (see serve).
func renderDatasourcesYaml(localPort int) string {
	datasourceUrl := fmt.Sprintf("http://127.0.0.1:%d", localPort)
	datasources := map[string]any{
		"apiVersion": 1,
		"datasources": []any{
			map[string]any{
				"name":      "Loki",
				"uid":       lokiDatasourceUid,
				"type":      "loki",
				"access":    "proxy",
				"url":       datasourceUrl,
				"isDefault": false,
				"editable":  false,
			},
			map[string]any{
				"name":      "Mimir",
				"uid":       "warp-mimir",
				"type":      "prometheus",
				"access":    "proxy",
				"url":       datasourceUrl + "/prometheus",
				"isDefault": true,
				"editable":  false,
			},
		},
	}
	datasourcesYaml, err := yaml.Marshal(datasources)
	if err != nil {
		panic(err)
	}
	return string(datasourcesYaml)
}

// renderLogsDrilldownPluginYaml enables the standard Grafana log explorer and
// points it at the stable provisioned Loki datasource. This app setting does
// not register datasource type "loki"; the native image plugin above is a
// separate invariant. Plugin provisioning is file-backed so every Grafana
// replica converges on the same configuration.
func renderLogsDrilldownPluginYaml(grafanaConfig *GrafanaConfig) string {
	pluginConfig := map[string]any{
		"apiVersion": 1,
		"apps": []any{
			map[string]any{
				"type":     logsDrilldownPluginID,
				"org_id":   1,
				"disabled": false,
				"jsonData": map[string]any{
					"dataSource": lokiDatasourceUid,
					"defaultTimeRange": map[string]any{
						"from": "now-1h",
						"to":   "now",
					},
					"interval":         configuredLokiRetention(grafanaConfig),
					"patternsDisabled": false,
				},
			},
		},
	}
	pluginYaml, err := yaml.Marshal(pluginConfig)
	if err != nil {
		panic(err)
	}
	return string(pluginYaml)
}

// withLogsDrilldownDatasourceDefault repairs app URLs generated while Grafana
// had no registered Loki implementation. Logs Drilldown treats an explicitly
// empty var-ds as a URL override, so its provisioned warp-loki default cannot
// recover that stale URL after the native plugin is deployed. Redirect only
// the exact GET route and preserve every other drilldown variable.
func withLogsDrilldownDatasourceDefault(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == logsDrilldownExplorePath {
			query := r.URL.Query()
			if query.Has("var-ds") && strings.TrimSpace(query.Get("var-ds")) == "" {
				query.Set("var-ds", lokiDatasourceUid)
				redirect := *r.URL
				redirect.RawQuery = query.Encode()
				http.Redirect(w, r, redirect.RequestURI(), http.StatusTemporaryRedirect)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// renderRemoteCacheSection points grafana's remote cache at the state
// database. The cache is shared by every grafana in the fleet, and the only
// shared store this env can offer it is the postgres that already holds that
// state. The env redis is NOT usable: it runs in cluster mode, where grafana
// fails every cache write with "ERR SELECT is not allowed in cluster mode".
// Grafana's redis remote cache client is a plain, non-cluster one, so dropping
// the database index would only trade SELECT for MOVED on every key outside
// the connected node's slots. Pointing at redis was silent -- the cache simply
// never held anything, and the id-service logged a failed write per token mint.
func renderRemoteCacheSection(grafanaConfig *GrafanaConfig) string {
	if grafanaConfig.Redis != nil {
		warp.Err.Printf(
			"grafana.yml redis is ignored: the remote cache uses the grafana database (cluster-mode redis rejects SELECT).\n",
		)
	}
	if grafanaConfig.Postgres == nil {
		// sqlite state, single instance: nothing to share a cache through
		return ""
	}
	return strings.Join([]string{
		"[remote_cache]",
		"type = database",
	}, "\n")
}

func loadCartoAPIKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read CARTO secret: %w", err)
	}
	var secret struct {
		APIKey string `yaml:"api_key"`
	}
	if err := yaml.Unmarshal(data, &secret); err != nil {
		// YAML parse errors can echo source text, so do not wrap the error.
		return "", errors.New("invalid CARTO secret YAML")
	}
	if strings.TrimSpace(secret.APIKey) == "" {
		return "", errors.New("CARTO secret is missing api_key")
	}
	return secret.APIKey, nil
}

func renderCartoGeomapSection(apiKey string) (string, error) {
	if apiKey == "" {
		return "", nil
	}
	baselayer := struct {
		Type   string `json:"type"`
		Config struct {
			Attribution string `json:"attribution"`
			URL         string `json:"url"`
		} `json:"config"`
	}{Type: "xyz"}
	baselayer.Config.Attribution = "© OpenStreetMap contributors © CARTO"
	baselayer.Config.URL = "https://a.basemaps.cartocdn.com/light_all/{z}/{x}/{y}.png?key=" + url.QueryEscape(apiKey)
	encoded, err := json.Marshal(baselayer)
	if err != nil {
		return "", err
	}
	return "[geomap]\ndefault_baselayer_config = " + string(encoded), nil
}

// renderUnifiedAlertingSection clusters the grafana alertmanagers of the ring
// hosts (grafana's alerting high availability), so a notification goes out
// once instead of once from every host. Every grafana still evaluates every
// rule and hands its alerts to its own alertmanager. The clustered
// alertmanagers gossip their notification logs and silences, and each waits
// its position in the cluster times ha_peer_timeout before it sends, so the
// first send dedupes the rest. Without ha_peers each one ran alone.
//
// Each alertmanager advertises the stable defaultAlertmanagerGossipPort, which
// the front owns on the route net like the ring ports and forwards from
// allowlisted ring peers to this container's listener (serve). Unlike the
// other child listeners that one binds the route address, not loopback:
// memberlist sends its udp packets from its listening socket, and Linux does
// not route a packet with a loopback source off the host. Its port is one of
// alertmanagerGossipListenPorts, never a warp port: warp DNATs its ports for
// every local address but loopback (see alertmanagerGossipListenPorts).
// Memberlist does not authenticate: ha_label only keeps other clusters'
// gossip out, and the route net is trusted as it is for the rings.
func renderUnifiedAlertingSection(env string, lanIp string, alertmanagerListenPort int, hostSettings *HostSettings, ringHosts []string) string {
	return strings.Join([]string{
		"[unified_alerting]",
		fmt.Sprintf("ha_listen_address = %s", alertmanagerGossipListenAddr(lanIp, alertmanagerListenPort)),
		fmt.Sprintf("ha_advertise_address = %s", net.JoinHostPort(lanIp, strconv.Itoa(defaultAlertmanagerGossipPort))),
		fmt.Sprintf("ha_peers = %s", strings.Join(ringJoinMembers(hostSettings, ringHosts, defaultAlertmanagerGossipPort), ",")),
		fmt.Sprintf("ha_label = %s-grafana-alertmanager", env),
	}, "\n")
}

// The grafana alertmanager's own gossip listener, which grafana.ini's
// ha_listen_address names and the front's defaultAlertmanagerGossipPort
// forwards to.
func alertmanagerGossipListenAddr(lanIp string, alertmanagerListenPort int) string {
	return net.JoinHostPort(lanIp, strconv.Itoa(alertmanagerListenPort))
}

// pickAlertmanagerGossipListenPort returns the first of ports free for both tcp
// and udp on the route address, as warp gives a new container the first free
// internal port. During a redeploy the old container's alertmanager holds one
// and the new container takes the other. Grafana binds it moments later; the
// ports are reserved from every host's ephemeral range, so only another grafana
// container could take it in between, and warp starts one candidate at a time.
// With none free the front stops, so the deploy poll fails and the running
// container stays, rather than grafana restarting on a port it cannot bind.
func pickAlertmanagerGossipListenPort(lanIp string, ports []int) (int, error) {
	bindErrs := []error{}
	for _, port := range ports {
		listenAddr := net.JoinHostPort(lanIp, strconv.Itoa(port))
		if err := probeTcpAndUdpBind(listenAddr); err != nil {
			bindErrs = append(bindErrs, err)
			continue
		}
		return port, nil
	}
	return 0, fmt.Errorf("no alertmanager gossip listen port %v is free on %s: %w", ports, lanIp, errors.Join(bindErrs...))
}

// probeTcpAndUdpBind binds and releases the address for tcp and udp, as
// memberlist binds both on one port.
func probeTcpAndUdpBind(listenAddr string) error {
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer listener.Close()
	packetConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return err
	}
	return packetConn.Close()
}

func renderGrafanaConfig(env string, domain string, lanIp string, grafanaHttpPort int, alertmanagerListenPort int, localPort int, hostSettings *HostSettings, ringHosts []string, grafanaConfig *GrafanaConfig, cartoAPIKey string) string {
	if grafanaConfig.Grafana == nil || grafanaConfig.Grafana.AdminPassword == "" {
		panic(errors.New("grafana.yml must have grafana.admin_password."))
	}

	var databaseSection string
	if postgres := grafanaConfig.Postgres; postgres != nil {
		postgresHostname := postgres.Hostname
		if postgresHostname == "" {
			postgresHostname = hostSettings.EnvVars["BRINGYOUR_POSTGRES_HOSTNAME"]
		}
		if postgresHostname == "" {
			panic(errors.New("No postgres hostname in grafana.yml or settings.yml env_vars."))
		}
		postgresPort := postgres.Port
		if postgresPort == 0 {
			postgresPort = 5432
		}
		postgresUser := postgres.User
		if postgresUser == "" {
			postgresUser = "grafana"
		}
		postgresDatabase := postgres.Database
		if postgresDatabase == "" {
			postgresDatabase = "grafana"
		}
		databaseSection = strings.Join([]string{
			"[database]",
			"type = postgres",
			fmt.Sprintf("host = %s:%d", postgresHostname, postgresPort),
			fmt.Sprintf("name = %s", postgresDatabase),
			fmt.Sprintf("user = %s", postgresUser),
			fmt.Sprintf(`password = """%s"""`, postgres.Password),
			"ssl_mode = disable",
		}, "\n")
	} else {
		// single instance fallback. state does not survive redeploys
		warp.Err.Printf("No postgres in grafana.yml. Grafana state will not survive redeploys.\n")
		databaseSection = strings.Join([]string{
			"[database]",
			"type = sqlite3",
		}, "\n")
	}

	remoteCacheSection := renderRemoteCacheSection(grafanaConfig)
	unifiedAlertingSection := renderUnifiedAlertingSection(env, lanIp, alertmanagerListenPort, hostSettings, ringHosts)
	geomapSection, err := renderCartoGeomapSection(cartoAPIKey)
	if err != nil {
		panic(err)
	}

	smtpSection := renderSmtpSection(grafanaConfig.Smtp)

	grafanaHostname := fmt.Sprintf("%s-grafana.%s", env, domain)

	grafanaIni := renderGrafanaIni(grafanaHttpPort, grafanaHostname, databaseSection, remoteCacheSection, unifiedAlertingSection, grafanaConfig.Grafana.AdminPassword, geomapSection, smtpSection)
	grafanaIniPath := filepath.Join(runDir, "grafana.ini")
	writeFile(grafanaIniPath, grafanaIni, 0640)

	datasourcesYaml := renderDatasourcesYaml(localPort)
	for _, provisioningDir := range []string{"datasources", "dashboards", "plugins", "alerting"} {
		if err := os.MkdirAll(filepath.Join(runDir, "provisioning", provisioningDir), 0755); err != nil {
			panic(err)
		}
	}
	writeFile(filepath.Join(runDir, "provisioning", "datasources", "loki.yml"), datasourcesYaml, 0644)
	writeFile(
		filepath.Join(runDir, "provisioning", "plugins", "logs-drilldown.yml"),
		renderLogsDrilldownPluginYaml(grafanaConfig),
		0644,
	)

	// alert rules (grafana unified alerting file provisioning).
	// grafana loads provisioning/alerting/*.yml at startup, so the rules
	// re-provision on every deploy. file provisioned rules are read only in
	// the ui; edit grafana/alerting in the warp repo and redeploy.
	// (dashboards are not file provisioned: they load into the grafana
	// database with `bringyourctl grafana load-defaults` in the server repo)
	alertingEntries, err := alertingFs.ReadDir("alerting")
	if err != nil {
		panic(err)
	}
	for _, entry := range alertingEntries {
		alertingYaml, err := alertingFs.ReadFile(fmt.Sprintf("alerting/%s", entry.Name()))
		if err != nil {
			panic(err)
		}
		writeFile(filepath.Join(runDir, "provisioning", "alerting", entry.Name()), string(alertingYaml), 0644)
	}

	if err := os.MkdirAll("/var/lib/grafana", 0755); err != nil {
		panic(err)
	}

	return grafanaIniPath
}

// renderGrafanaIni is grafana.ini, with the sections renderGrafanaConfig
// derives.
//
// The login session cookie is hardened as Grafana's security hardening guide
// documents. Extender hosts are getting names under example.com
// (<id>.extender.example.com, mmm lag.dev/PLAN.md N1, C3), and each runs
// software its volunteer controls. Until that zone is on the Public Suffix
// List, a page on such a host is same-site with grafana.example.com and can
// set a cookie for all of example.com. The __Host- prefix makes browsers
// accept the session cookie only from this host, Secure, with Path=/ and no
// Domain, so no sibling host can set, overwrite or receive it; it relies on
// root_url having no subpath. SameSite=Strict keeps the cookie off every
// request another site starts, including a same-site sibling's. That means a
// link into Grafana from another site, such as an alert notification, first
// lands on the login page. Grafana's login is its own form (no OAuth or SAML,
// which would need lax).
//
// smtpSection is the email transport (renderSmtpSection), or "" for none.
func renderGrafanaIni(grafanaHttpPort int, grafanaHostname string, databaseSection string, remoteCacheSection string, unifiedAlertingSection string, adminPassword string, geomapSection string, smtpSection string) string {
	return fmt.Sprintf(`
[server]
protocol = http
; the authenticated go front is the only intended caller
http_addr = 127.0.0.1
http_port = %d
domain = %s
root_url = https://%s/

%s

%s

%s

[auth]
login_cookie_name = __Host-grafana_session

[auth.anonymous]
; anonymous access stays off (the default); this only keeps grafana's version
; and commit out of the answers a caller who is not signed in gets
; (/api/health, the login page's build info)
hide_version = true

[metrics]
; grafana's own process metrics (/metrics, /metrics/plugins/<id>) are served
; to anyone when enabled, and nothing reads them: the services push their
; metrics and nothing scrapes grafana. The front also answers 404 there
; (withoutGrafanaMetrics).
enabled = false

[snapshots]
; a snapshot is stored only in this grafana's own database, never published
; to an outside snapshot server (external_enabled defaults to true, which
; offers "publish to snapshots.raintank.io"). Local snapshots keep grafana's
; defaults.
external_enabled = false

[security]
admin_user = admin
admin_password = """%s"""
cookie_secure = true
cookie_samesite = strict
; avatars are not loaded from gravatar.com, whose urls carry a hash of each
; user's email
disable_gravatar = true

[users]
allow_sign_up = false

[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false

[news]
; the home page does not fetch grafana.com's news feed
news_feed_enabled = false

%s

%s

[plugins]
; Logs Drilldown and the Grafana-13 standalone Prometheus and Loki datasources
; are checksum-pinned and baked into the image. Do not make container readiness
; depend on Grafana's asynchronous internet downloader.
preinstall_disabled = true

[paths]
data = /var/lib/grafana
logs = /var/lib/grafana/logs
plugins = /var/lib/grafana/plugins
provisioning = %s/provisioning
`,
		grafanaHttpPort,
		grafanaHostname,
		grafanaHostname,
		databaseSection,
		remoteCacheSection,
		unifiedAlertingSection,
		adminPassword,
		geomapSection,
		smtpSection,
		runDir,
	)
}

// the go http front

// authenticatedPushHandler applies authentication before exposing a bounded
// request body to an ingestion backend.
func authenticatedPushHandler(users []*ServiceUser, maxBodyBytes int64, next http.Handler) http.Handler {
	return requireRole(users, "push", http.MaxBytesHandler(next, maxBodyBytes))
}

// publishHandlers carries the backends the stable publish listeners share.
type publishHandlers struct {
	users            []*ServiceUser
	lokiProxy        http.Handler
	mimirProxy       http.Handler
	statsPushHandler http.Handler
}

// newPublishMux serves the ingestion routes carried by every binding of the
// stable publish port. Each one uses the same credentials as the public front
// even when the caller is local.
func newPublishMux(handlers publishHandlers) *http.ServeMux {
	publishMux := http.NewServeMux()
	publishMux.Handle("/loki/api/v1/push", authenticatedPushHandler(handlers.users, maxLokiPushBodyBytes, handlers.lokiProxy))
	// the stats push handler bounds its own body, so it can answer a push over
	// its limit with that limit (statsPushSettings.MaxBodyBytes)
	publishMux.Handle("/metrics/job/", requireRole(handlers.users, "push", handlers.statsPushHandler))
	publishMux.Handle("/api/v1/push", authenticatedPushHandler(handlers.users, maxMimirPushBodyBytes, handlers.mimirProxy))
	return publishMux
}

// newLoopbackPublishMux adds the datasource read routes to the ingestion
// routes. The co-located grafana provisions these paths on the stable publish
// port because it is the only address identical on every host, and grafana's
// datasource rows are shared fleet-wide through the env postgres (see
// renderDatasourcesYaml). They carry no credentials because this mux is served
// ONLY on the loopback binding, where the loki and mimir children it proxies
// already answer unauthenticated on the same host loopback
// (childListenAddress) -- which is exactly what the datasources dialed
// directly before. The lan binding must keep using newPublishMux: it is
// reachable from every routed host, and these routes read all logs and
// metrics. The longer /loki/api/v1/push pattern still wins over /loki/, so
// ingestion on this mux stays authenticated.
func newLoopbackPublishMux(handlers publishHandlers) *http.ServeMux {
	loopbackMux := newPublishMux(handlers)
	loopbackMux.Handle("/loki/", handlers.lokiProxy)
	loopbackMux.Handle("/prometheus/", handlers.mimirProxy)
	return loopbackMux
}

// frontHandlers carries the backends only the public front on the service
// port serves, beside the backends it shares with the publish listeners.
type frontHandlers struct {
	status       http.Handler
	statsHtml    http.Handler
	statsJson    http.Handler
	grafanaProxy http.Handler
}

// newFrontMux serves the public front on the service port, which the lb
// publishes on the grafana hostnames (see the route list at the top of this
// file). Every path no route below names goes to grafana, which handles its
// own auth.
//
// Grafana never receives a request for its own process metrics: see
// withoutGrafanaMetrics. The authenticated stats push route /metrics/job/ is
// the front's own and is matched before the grafana route.
func newFrontMux(handlers publishHandlers, front frontHandlers) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/status", front.status)
	mux.Handle("/loki/api/v1/push", authenticatedPushHandler(handlers.users, maxLokiPushBodyBytes, handlers.lokiProxy))
	mux.Handle("/loki/", requireRole(handlers.users, "query", handlers.lokiProxy))
	mux.Handle("/metrics/job/", requireRole(handlers.users, "push", handlers.statsPushHandler))
	mux.Handle("/api/v1/push", authenticatedPushHandler(handlers.users, maxMimirPushBodyBytes, handlers.mimirProxy))
	mux.Handle("/prometheus/", requireRole(handlers.users, "query", handlers.mimirProxy))
	mux.Handle("/stats", front.statsHtml)
	mux.Handle("/stats.json", front.statsJson)
	mux.Handle("/", withoutGrafanaMetrics(withLogsDrilldownDatasourceDefault(front.grafanaProxy)))
	return mux
}

// withoutGrafanaMetrics answers 404 itself for a request Grafana would read as
// its own process metrics: /metrics, or any path under /metrics/, which
// covers /metrics/plugins/<id>. Grafana serves these to anyone unless
// grafana.ini turns them off (renderGrafanaIni [metrics]), and nothing reads
// them: the services push their metrics and nothing scrapes grafana. Closing
// them here as well keeps them closed if that switch is ever turned back on.
//
// The check reads the decoded path, as Grafana does. A mux pattern is not
// enough: the mux keeps an escaped slash inside one path segment, so
// /metrics%2Fplugins%2F<id> matches no /metrics/ pattern and falls through to
// the grafana route, and the proxy forwards it escaped, for Grafana to decode.
func withoutGrafanaMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" || strings.HasPrefix(r.URL.Path, "/metrics/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Rejects an empty, hostname, or wildcard service address so a missing host-
// networking environment cannot silently restore the original exposure.
func validateExactListenAddrs(listenAddrs []string) error {
	if len(listenAddrs) == 0 {
		return errors.New("service has no listen addresses")
	}
	for _, listenAddr := range listenAddrs {
		listenHost, _, err := net.SplitHostPort(listenAddr)
		if err != nil {
			return fmt.Errorf("invalid service listen address %q: %w", listenAddr, err)
		}
		listenIp, err := netip.ParseAddr(listenHost)
		if err != nil || listenIp.IsUnspecified() {
			return fmt.Errorf("service listen address %q is not an exact IP", listenAddr)
		}
	}
	return nil
}

// configuredPublishIps returns the exact non-loopback addresses that carry
// authenticated ingestion. The LAN identity is always present for the local
// fleet; a configured VPN identity adds the private offsite path without
// restoring a wildcard listener.
func configuredPublishIps(host string, lanIp string, publishRoutes map[string]string) ([]string, error) {
	lanAddr, err := netip.ParseAddr(strings.TrimSpace(lanIp))
	if err != nil || lanAddr.IsUnspecified() || lanAddr.IsLoopback() {
		return nil, fmt.Errorf("invalid LAN publish address %q for %s", lanIp, host)
	}
	publishIps := []string{lanAddr.String()}
	vpnIp, ok := publishRoutes[host]
	if !ok {
		return publishIps, nil
	}
	vpnAddr, err := netip.ParseAddr(strings.TrimSpace(vpnIp))
	if err != nil || vpnAddr.IsUnspecified() || vpnAddr.IsLoopback() {
		return nil, fmt.Errorf("invalid configured publish address %q for %s", vpnIp, host)
	}
	if vpnAddr != lanAddr {
		publishIps = append(publishIps, vpnAddr.String())
	}
	return publishIps, nil
}

// serve exposes public traffic only on Warp's exact service addresses, exposes
// authenticated push-only traffic on loopback plus the exact configured LAN
// and VPN addresses, and starts source-allowlisted ring proxies on the LAN.
// A childReadyCheck is either independent of the stable publisher or requires
// it, as Grafana's cross-datasource check does.
type childReadyCheck struct {
	name                       string
	url                        string
	method                     string
	body                       string
	username                   string
	password                   string
	requireDatasourceQueryBody bool
	requiresPublisher          bool
}

// childReadyChecks returns the readiness probe for each child. Loki and Mimir
// answer /ready with the modules still starting; Grafana answers /api/health.
// The final POST crosses Grafana's datasource implementation and both
// provisioned backends. A datasource database row alone is insufficient:
// Grafana returns plugin.notRegistered when the corresponding executable
// plugin is absent from a custom image.
func childReadyChecks(lokiHttpPort int, mimirHttpPort int, grafanaHttpPort int, adminPassword string) []childReadyCheck {
	datasourceQuery, err := json.Marshal(map[string]any{
		"from": "now-1m",
		"to":   "now",
		"queries": []any{
			map[string]any{
				"refId":      "M",
				"datasource": map[string]string{"uid": "warp-mimir", "type": "prometheus"},
				"expr":       "vector(1)",
				"instant":    true,
				"range":      false,
				"format":     "time_series",
			},
			map[string]any{
				"refId":      "L",
				"datasource": map[string]string{"uid": lokiDatasourceUid, "type": "loki"},
				"expr":       `sum(count_over_time({service="web"}[1m]))`,
				"instant":    true,
				"range":      false,
				"queryType":  "instant",
				"maxLines":   1,
			},
		},
	})
	if err != nil {
		panic(err)
	}
	return []childReadyCheck{
		{
			name: "loki",
			url:  fmt.Sprintf("http://%s:%d/ready", childListenAddress, lokiHttpPort),
		},
		{
			name: "mimir",
			url:  fmt.Sprintf("http://%s:%d/ready", childListenAddress, mimirHttpPort),
		},
		{
			name: "grafana",
			url:  fmt.Sprintf("http://%s:%d/api/health", childListenAddress, grafanaHttpPort),
		},
		{
			name:                       "grafana-datasources",
			url:                        fmt.Sprintf("http://%s:%d/api/ds/query", childListenAddress, grafanaHttpPort),
			method:                     http.MethodPost,
			body:                       string(datasourceQuery),
			username:                   "admin",
			password:                   adminPassword,
			requireDatasourceQueryBody: true,
			requiresPublisher:          true,
		},
	}
}

// requireChildReadyCheck returns the named probe. The names are fixed in
// childReadyChecks, so a miss is a programming error.
func requireChildReadyCheck(checks []childReadyCheck, name string) childReadyCheck {
	for _, check := range checks {
		if check.name == name {
			return check
		}
	}
	panic(errors.New(fmt.Sprintf("No child ready check named %s", name)))
}

func newChildReadyClient() *http.Client {
	return &http.Client{Timeout: childReadyTimeout}
}

// checkChildReady reports the child unready unless its endpoint answers 2xx.
// The body of a 503 names what is still starting, which is the whole
// diagnostic value of the probe, so a bounded prefix of it goes in the error.
func checkChildReady(ctx context.Context, client *http.Client, check childReadyCheck) error {
	method := check.method
	if method == "" {
		method = http.MethodGet
	}
	request, err := http.NewRequestWithContext(ctx, method, check.url, strings.NewReader(check.body))
	if err != nil {
		return fmt.Errorf("%s: %s", check.name, err)
	}
	if check.username != "" || check.password != "" {
		request.SetBasicAuth(check.username, check.password)
	}
	if check.body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("%s: %s", check.name, err)
	}
	defer response.Body.Close()
	bodyLimit := int64(256)
	if check.requireDatasourceQueryBody && 200 <= response.StatusCode && response.StatusCode < 300 {
		bodyLimit = 64 * 1024
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
	if response.StatusCode < 200 || 300 <= response.StatusCode {
		return fmt.Errorf(
			"%s: %d %s",
			check.name,
			response.StatusCode,
			strings.Join(strings.Fields(string(body)), " "),
		)
	}
	if check.requireDatasourceQueryBody {
		if err := validateDatasourceQueryResponse(body, "M", "L"); err != nil {
			return fmt.Errorf("%s: %s", check.name, err)
		}
	}
	return nil
}

// validateDatasourceQueryResponse rejects Grafana's HTTP-200 result envelopes
// when one datasource failed inside the request. Empty Loki frames are valid:
// the readiness contract is executable query plumbing, not recent traffic.
func validateDatasourceQueryResponse(body []byte, refIds ...string) error {
	var response struct {
		Results map[string]struct {
			Status int               `json:"status"`
			Error  string            `json:"error"`
			Frames []json.RawMessage `json:"frames"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return fmt.Errorf("invalid query response: %w", err)
	}
	for _, refId := range refIds {
		result, ok := response.Results[refId]
		if !ok {
			return fmt.Errorf("query response omitted result %s", refId)
		}
		if result.Error != "" {
			return fmt.Errorf("query %s: %s", refId, strings.Join(strings.Fields(result.Error), " "))
		}
		if result.Status < 200 || 300 <= result.Status {
			return fmt.Errorf("query %s returned status %d", refId, result.Status)
		}
	}
	return nil
}

// childHealthCheck adapts a readiness probe to warp.ChildSettings.
func childHealthCheck(check childReadyCheck) func(ctx context.Context) error {
	client := newChildReadyClient()
	return func(ctx context.Context) error {
		return checkChildReady(ctx, client, check)
	}
}

// lokiChildSettings supervises loki on exit and on lokiHealthCheck.
// Each child of the bundle starts from warp.DefaultChildSettings, so each
// starts with GOMAXPROCS bounded by warp.DefaultChildMaxProcs when the block
// has no core limit (and with the block's limit when it has one).
func mimirChildSettings(readyChecks []childReadyCheck) *warp.ChildSettings {
	mimirSettings := warp.DefaultChildSettings()
	// flush blocks to minio on stop
	mimirSettings.StopTimeout = 120 * time.Second
	mimirSettings.HealthCheck = childHealthCheck(requireChildReadyCheck(readyChecks, "mimir"))
	mimirSettings.HealthCheckInterval = childHealthCheckInterval
	mimirSettings.UnhealthyTimeout = childUnhealthyTimeout
	return mimirSettings
}

func grafanaChildSettings() *warp.ChildSettings {
	return warp.DefaultChildSettings()
}

func lokiChildSettings(readyChecks []childReadyCheck, lokiHttpPort int) *warp.ChildSettings {
	lokiSettings := warp.DefaultChildSettings()
	// flush chunks to minio on stop
	lokiSettings.StopTimeout = 120 * time.Second
	lokiSettings.HealthCheck = lokiHealthCheck(
		requireChildReadyCheck(readyChecks, "loki"),
		fmt.Sprintf("http://%s:%d/metrics", childListenAddress, lokiHttpPort),
	)
	lokiSettings.HealthCheckInterval = childHealthCheckInterval
	lokiSettings.UnhealthyTimeout = childUnhealthyTimeout
	return lokiSettings
}

// lokiHealthCheck passes while loki is ready, or while its WAL replay advances.
//
// Loki replays the whole WAL before its ingester joins the ring, and /ready
// answers 503 (ingester Starting) until the replay ends. The WAL bounds the
// replay, but a large one runs far past childUnhealthyTimeout. On 2026-11-06
// edge-0's loki restarted with a 33 GB WAL: its flushes had failed against
// the loki bucket's MinIO quota. The supervisor killed it every 10 minutes
// mid-replay, and each restart began the replay again.
//
// A replay advances when one of its counters grew since the previous probe
// of the same process. A replay that stalls (every flush failing, say) still
// fails the probe, as does a loki that is neither ready nor replaying
// (SIGNALS.md 11.13), so either is restarted after childUnhealthyTimeout.
// Deploy readiness (/status, the publishers) still waits for /ready itself.
func lokiHealthCheck(readyCheck childReadyCheck, metricsUrl string) func(ctx context.Context) error {
	client := newChildReadyClient()
	// the previous replay reading. A restarted loki can briefly overlap the
	// last probe of the process before it, so readings are locked.
	var stateLock sync.Mutex
	var previous lokiWalReplay
	return func(ctx context.Context) error {
		readyErr := checkChildReady(ctx, client, readyCheck)
		if readyErr == nil {
			return nil
		}
		replay, err := readLokiWalReplay(ctx, client, metricsUrl)
		if err != nil {
			return fmt.Errorf("%w; WAL replay unknown: %s", readyErr, err)
		}
		stateLock.Lock()
		advanced := replay.advancedSince(previous)
		previous = replay
		stateLock.Unlock()
		if !replay.active {
			return readyErr
		}
		if !advanced {
			return fmt.Errorf("%w; WAL replay did not advance since the last check (%s)", readyErr, replay)
		}
		warp.Err.Printf("[loki]WAL replay advancing (%s); not ready: %s\n", replay, readyErr)
		return nil
	}
}

// lokiWalReplay is one reading of loki's WAL replay metrics.
type lokiWalReplay struct {
	active bool
	// lokiWalReplayProgressMetrics, each summed over its series
	counters map[string]float64
}

// advancedSince reports whether a replay grew a counter since an earlier
// reading of the same process. Both readings must be of a replay in progress.
// A counter that went down belongs to a restarted process, so that reading
// is a new baseline and not progress.
func (self lokiWalReplay) advancedSince(previous lokiWalReplay) bool {
	if !self.active || !previous.active {
		return false
	}
	advanced := false
	for _, name := range lokiWalReplayProgressMetrics {
		current, before := self.counters[name], previous.counters[name]
		if current < before {
			return false
		}
		if before < current {
			advanced = true
		}
	}
	return advanced
}

func (self lokiWalReplay) String() string {
	return fmt.Sprintf(
		"recovered %.0f bytes, %.0f entries, %.0f duplicate entries; flushed %.0f chunks",
		self.counters["loki_ingester_wal_recovered_bytes_total"],
		self.counters["loki_ingester_wal_recovered_entries_total"],
		self.counters["loki_ingester_wal_duplicate_entries_total"],
		self.counters["loki_ingester_chunks_flushed_total"],
	)
}

// readLokiWalReplay reads the replay gauge and counters from loki's /metrics.
// A loki that does not expose the gauge is not replaying.
func readLokiWalReplay(ctx context.Context, client *http.Client, metricsUrl string) (lokiWalReplay, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsUrl, nil)
	if err != nil {
		return lokiWalReplay{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return lokiWalReplay{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return lokiWalReplay{}, fmt.Errorf("metrics: %d", response.StatusCode)
	}
	metricFamilies, err := parseExposition(response.Header.Get("Content-Type"), response.Body)
	if err != nil {
		return lokiWalReplay{}, fmt.Errorf("metrics: %w", err)
	}
	replay := lokiWalReplay{counters: map[string]float64{}}
	for _, metricFamily := range metricFamilies {
		name := metricFamily.GetName()
		if name == lokiWalReplayActiveMetric {
			replay.active = 0 < sumMetricFamily(metricFamily)
		} else if slices.Contains(lokiWalReplayProgressMetrics, name) {
			replay.counters[name] = sumMetricFamily(metricFamily)
		}
	}
	return replay, nil
}

// sumMetricFamily adds the counter, gauge or untyped value of every series.
func sumMetricFamily(metricFamily *dto.MetricFamily) float64 {
	sum := float64(0)
	for _, metric := range metricFamily.GetMetric() {
		switch {
		case metric.Counter != nil:
			sum += metric.GetCounter().GetValue()
		case metric.Gauge != nil:
			sum += metric.GetGauge().GetValue()
		case metric.Untyped != nil:
			sum += metric.GetUntyped().GetValue()
		}
	}
	return sum
}

// readinessLatch gates the deploy poll on the children and stable publishers,
// once. The latch is one way: after both readiness phases pass, /status stays
// ok, so a later blip cannot pull an already serving container out of rotation.
// Runtime health belongs to the supervisor and the monitor, not to the deploy
// poll. Same shape as the api and taskworker readiness latches.
type readinessLatch struct {
	stateLock sync.Mutex
	ready     bool
	err       error
}

// notReadyStatusJson names the child that is holding the deploy poll. The
// status MUST start with the word "error": that prefix is the whole contract
// with warpctl, whose WarpStatusResponse.IsError matches "^(?i)error(\\s|:)" and
// is the only thing that fails a poll -- the http status code is not read on
// the deploy path.
func notReadyStatusJson(readyErr error) []byte {
	body, err := json.Marshal(map[string]string{
		"version":        os.Getenv("WARP_VERSION"),
		"config_version": os.Getenv("WARP_CONFIG_VERSION"),
		"status":         fmt.Sprintf("error not ready (%s)", readyErr),
	})
	if err != nil {
		return []byte(`{"status":"error not ready"}`)
	}
	return body
}

func newReadinessLatch() *readinessLatch {
	return &readinessLatch{
		err: errors.New("starting"),
	}
}

func (self *readinessLatch) setReady() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ready = true
	self.err = nil
}

func (self *readinessLatch) setUnready(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ready {
		return
	}
	self.err = err
}

func (self *readinessLatch) status() (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ready, self.err
}

// waitForChecks returns after the first round every check passes. It updates
// the diagnostic exposed by /status but deliberately does not latch ready:
// startup still has to bind every stable publisher before the deploy poll may
// retire the old generation. A check that flaps while the fleet cycles is
// fine; one passing round inside the deploy poll budget is enough.
func (self *readinessLatch) waitForChecks(event *warp.Event, checks []childReadyCheck) bool {
	client := newChildReadyClient()
	for !event.IsSet() {
		var err error
		for _, check := range checks {
			checkCtx, checkCancel := context.WithTimeout(event.Ctx, childReadyTimeout)
			err = checkChildReady(checkCtx, client, check)
			checkCancel()
			if err != nil {
				break
			}
		}
		if err == nil {
			return true
		}
		self.setUnready(err)
		event.WaitForSet(readinessCheckInterval)
	}
	return false
}

func partitionReadyChecks(checks []childReadyCheck) (beforePublisher []childReadyCheck, afterPublisher []childReadyCheck) {
	for _, check := range checks {
		if check.requiresPublisher {
			afterPublisher = append(afterPublisher, check)
		} else {
			beforePublisher = append(beforePublisher, check)
		}
	}
	return
}

func waitForReadinessChecks(event *warp.Event, readiness *readinessLatch, checks []childReadyCheck, serveErrors <-chan error) (bool, error) {
	checksReady := make(chan bool, 1)
	if len(checks) == 0 {
		checksReady <- !event.IsSet()
	} else {
		go func() {
			checksReady <- readiness.waitForChecks(event, checks)
		}()
	}
	return waitForReadinessResult(event, checksReady, serveErrors)
}

// waitForReadinessResult gives an already-observed listener failure priority
// over a simultaneous successful readiness result. Go select deliberately
// randomizes among ready cases, so the success branch must check the error
// channel once more before permitting the next startup boundary.
func waitForReadinessResult(event *warp.Event, checksReady <-chan bool, serveErrors <-chan error) (bool, error) {
	// Prefer an already-buffered check result here so the deterministic
	// post-success arbitration below is exercised even when the listener error
	// was buffered at the same boundary.
	select {
	case ready := <-checksReady:
		return readinessResultAfterCheck(ready, serveErrors)
	default:
	}
	select {
	case ready := <-checksReady:
		return readinessResultAfterCheck(ready, serveErrors)
	case <-event.Ctx.Done():
		return false, nil
	case err := <-serveErrors:
		return false, err
	}
}

func readinessResultAfterCheck(ready bool, serveErrors <-chan error) (bool, error) {
	if err := bufferedServeError(serveErrors); err != nil {
		return false, err
	}
	return ready, nil
}

func bufferedServeError(serveErrors <-chan error) error {
	select {
	case err := <-serveErrors:
		return err
	default:
		return nil
	}
}

// activatePublishersWhenReady keeps the stable SO_REUSEPORT sockets out of
// the kernel's listener pool until Loki, Mimir, and Grafana have each answered
// directly. Checks that traverse Grafana's provisioned datasources run after
// activation because those datasources intentionally use the stable loopback
// publisher; running them before activation would create a readiness cycle.
// /status becomes ready only after both phases and a successful activation.
func activatePublishersWhenReady(event *warp.Event, readiness *readinessLatch, checks []childReadyCheck, serveErrors <-chan error, activate func() error) (bool, error) {
	beforePublisher, afterPublisher := partitionReadyChecks(checks)
	ready, err := waitForReadinessChecks(event, readiness, beforePublisher, serveErrors)
	if err != nil || !ready {
		return false, err
	}
	// Close the interval between phase return and publisher activation.
	if err := bufferedServeError(serveErrors); err != nil {
		return false, err
	}
	if event.IsSet() {
		return false, nil
	}
	if err := activate(); err != nil {
		return false, err
	}
	ready, err = waitForReadinessChecks(event, readiness, afterPublisher, serveErrors)
	if err != nil || !ready {
		return false, err
	}
	// A publisher Serve can fail as the dependent checks finish; an error
	// already reported at this boundary must win over the ready latch.
	if err := bufferedServeError(serveErrors); err != nil {
		return false, err
	}
	if event.IsSet() {
		return false, nil
	}
	warp.Err.Printf("Ready. Every child answered its readiness endpoint and every publisher is listening.\n")
	readiness.setReady()
	return true, nil
}

type publishListener struct {
	listenAddr string
	server     *http.Server
}

type reusePortListenFunc func(string) (net.Listener, error)

// activatePublishListeners binds every stable address before starting any
// HTTP server. If one bind fails, the already acquired sockets are closed so
// an unready candidate cannot remain in the SO_REUSEPORT pool.
func activatePublishListeners(publishListeners []publishListener, serveErrors chan<- error, listen reusePortListenFunc) error {
	listeners := make([]net.Listener, 0, len(publishListeners))
	for _, publisher := range publishListeners {
		listener, err := listen(publisher.listenAddr)
		if err != nil {
			for _, acquired := range listeners {
				acquired.Close()
			}
			return fmt.Errorf("listen on publisher %s: %w", publisher.listenAddr, err)
		}
		listeners = append(listeners, listener)
	}
	for i, publisher := range publishListeners {
		listener := listeners[i]
		warp.Err.Printf("Listening on %s (reuseport)\n", publisher.listenAddr)
		go func(server *http.Server, listener net.Listener) {
			serveErrors <- server.Serve(listener)
		}(publisher.server, listener)
	}
	return nil
}

func serve(event *warp.Event, env string, host string, lanIp string, publishIps []string, ringHosts []string, hostSettings *HostSettings, grafanaConfig *GrafanaConfig, readyChecks []childReadyCheck, lokiHttpPort int, grafanaHttpPort int, mimirHttpPort int, alertmanagerListenPort int, localPort int, lokiRing ringProxyPorts, mimirRing ringProxyPorts) error {
	lokiUrl, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", lokiHttpPort))
	if err != nil {
		return err
	}
	grafanaUrl, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", grafanaHttpPort))
	if err != nil {
		return err
	}
	mimirUrl, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mimirHttpPort))
	if err != nil {
		return err
	}

	newProxy := func(target *url.URL) *httputil.ReverseProxy {
		proxy := httputil.NewSingleHostReverseProxy(target)
		// stream long responses and tails
		proxy.FlushInterval = 100 * time.Millisecond
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			warp.Err.Printf("Proxy error %s (%s)\n", r.URL.Path, err)
			http.Error(w, "Bad gateway.", http.StatusBadGateway)
		}
		return proxy
	}
	lokiProxy := newProxy(lokiUrl)
	grafanaProxy := newProxy(grafanaUrl)
	mimirProxy := newProxy(mimirUrl)
	statsPushHandler := newStatsPushHandler(mimirUrl)

	var adminPassword string
	if grafanaConfig.Grafana != nil {
		adminPassword = grafanaConfig.Grafana.AdminPassword
	}
	publicStats := newPublicIndex(grafanaUrl, adminPassword)
	publicStatsFeed := newStatsFeed(mimirUrl, env)

	status, err := json.Marshal(map[string]string{
		"version":        os.Getenv("WARP_VERSION"),
		"config_version": os.Getenv("WARP_CONFIG_VERSION"),
		"status":         "ok",
	})
	if err != nil {
		return err
	}

	// Hold the deploy poll until loki, mimir, and grafana are all up and the
	// stable publishers are safely active. Until then the status names the
	// child that is not, so the failing poll in the journal says which one.
	readiness := newReadinessLatch()

	handlers := publishHandlers{
		users:            grafanaConfig.Users,
		lokiProxy:        lokiProxy,
		mimirProxy:       mimirProxy,
		statsPushHandler: statsPushHandler,
	}

	mux := newFrontMux(handlers, frontHandlers{
		status: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if ready, readyErr := readiness.status(); !ready {
				w.WriteHeader(http.StatusServiceUnavailable)
				w.Write(notReadyStatusJson(readyErr))
				return
			}
			w.Write(status)
		}),
		statsHtml: http.HandlerFunc(publicStats.serveHtml),
		statsJson: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serveStatsJson(w, r, publicStats, publicStatsFeed)
		}),
		grafanaProxy: grafanaProxy,
	})

	server := &http.Server{
		Handler: mux,
		// no write timeout, to support tail
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}

	// SO_REUSEPORT lets old and new containers overlap on the stable publisher.

	localMux := newPublishMux(handlers)
	localServer := &http.Server{
		Handler:           localMux,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}

	loopbackMux := newLoopbackPublishMux(handlers)
	loopbackServer := &http.Server{
		Handler:           loopbackMux,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       5 * time.Minute,
	}

	mainListenAddrs, err := warp.ServiceListenAddrs(80)
	if err != nil {
		return err
	}
	if err := validateExactListenAddrs(mainListenAddrs); err != nil {
		return err
	}
	publishListeners := []publishListener{
		{net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", localPort)), loopbackServer},
	}
	for _, publishIp := range publishIps {
		publishListeners = append(publishListeners, publishListener{
			net.JoinHostPort(publishIp, fmt.Sprintf("%d", localPort)), localServer,
		})
	}

	serveErrors := make(chan error, len(mainListenAddrs)+len(publishListeners))
	for _, mainListenAddr := range mainListenAddrs {
		go func() {
			warp.Err.Printf("Listening on %s\n", mainListenAddr)
			listener, err := net.Listen("tcp", mainListenAddr)
			if err != nil {
				serveErrors <- err
				return
			}
			serveErrors <- server.Serve(listener)
		}()
	}
	allowedRingIps, err := ringAllowedIps(hostSettings, ringHosts)
	if err != nil {
		return err
	}
	for _, r := range []ringProxyPorts{lokiRing, mimirRing} {
		startRingReusePortProxy(event, lanIp, allowedRingIps, r.grpcExternal, net.JoinHostPort(childListenAddress, strconv.Itoa(r.grpcInternal)), false)
		startRingReusePortProxy(event, lanIp, allowedRingIps, r.gossipExternal, net.JoinHostPort(childListenAddress, strconv.Itoa(r.gossipInternal)), true)
	}
	startRingReusePortProxy(event, lanIp, allowedRingIps, defaultAlertmanagerGossipPort, alertmanagerGossipListenAddr(lanIp, alertmanagerListenPort), true)

	publishersActive, startupErr := activatePublishersWhenReady(
		event,
		readiness,
		readyChecks,
		serveErrors,
		func() error {
			return activatePublishListeners(publishListeners, serveErrors, warp.ListenReusePort)
		},
	)
	if !publishersActive {
		if startupErr != nil {
			event.Set()
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer shutdownCancel()
		drainFronts(shutdownCtx, server, localServer, loopbackServer)
		return startupErr
	}

	// the co-located mimir is ready: the publishers activate after it
	go statsPushHandler.runMetricsPublisher(event.Ctx, frontMetricsLabels(env, host))

	return waitAndDrainFronts(event, serveErrors, server, localServer, loopbackServer)
}

type gracefulHTTPServer interface {
	Shutdown(context.Context) error
	Close() error
}

// Waits for an ordinary stop or the first listener failure, then closes every
// accepting front before returning to the child-stop boundary in main.
func waitAndDrainFronts(event *warp.Event, serveErrors <-chan error, servers ...gracefulHTTPServer) error {
	var serveErr error
	select {
	case <-event.Ctx.Done():
	case serveErr = <-serveErrors:
		// A single failed listener must retire the other accepting fronts before
		// the co-located children stop. main will surface serveErr after the
		// ordered shutdown completes.
		event.Set()
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	drainFronts(shutdownCtx, servers...)
	return serveErr
}

// Starts every graceful shutdown concurrently so a long request on one front
// cannot leave another SO_REUSEPORT listener accepting. A front that cannot
// drain within the shared deadline is closed before its child is allowed to
// stop; otherwise an active connection could outlive the ordering boundary.
func drainFronts(ctx context.Context, servers ...gracefulHTTPServer) {
	shutdownWaitGroup := &sync.WaitGroup{}
	for _, server := range servers {
		shutdownWaitGroup.Add(1)
		go func() {
			defer shutdownWaitGroup.Done()
			if err := server.Shutdown(ctx); err != nil {
				server.Close()
			}
		}()
	}
	shutdownWaitGroup.Wait()
}

// requireRole enforces basic auth against the service users with the role
func requireRole(users []*ServiceUser, role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, password, ok := r.BasicAuth()
		if ok {
			for _, user := range users {
				if user.Name == "" || user.Password == "" || !slices.Contains(user.Roles, role) {
					continue
				}
				nameMatch := subtle.ConstantTimeCompare([]byte(user.Name), []byte(name)) == 1
				passwordMatch := subtle.ConstantTimeCompare([]byte(user.Password), []byte(password)) == 1
				if nameMatch && passwordMatch {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="warp grafana"`)
		http.Error(w, "Unauthorized.", http.StatusUnauthorized)
	})
}

// the public dashboards directory, served at /stats (html) and merged into
// /stats.json (see stats.go for the flat stats side of that feed).
// it lists the grafana public dashboards (dashboards tagged "public" in the
// server repo, published by `bringyourctl grafana load-defaults`), read live
// from grafana's public dashboards api with the admin credentials and cached
// briefly. these are the exact paths /stats and /stats.json; grafana's own
// assets under /public/ and its /public-dashboards/<token> views stay on "/"
//
// a public dashboard also tagged "unlisted" (server repo grafana.UnlistedTag)
// is left out of the directory. it is still published, and its
// /public-dashboards/<token> view works for whoever is given the link. the
// unlisted dashboards are read from grafana's search api with each refresh,
// and the directory fails closed: a refresh lists nothing unless the search
// answered, so no failure lists a dashboard the search would have left out

// the tag that leaves a public dashboard out of the directory
const publicIndexUnlistedTag = "unlisted"

// tunes the public dashboards directory
type publicIndexSettings struct {
	// how long a fetched directory is served before grafana is read again,
	// 30 s so a newly published dashboard appears soon without reading grafana
	// on every request. a failed refresh serves the last fetched directory,
	// however old. zero reads grafana on every request
	CacheTtl time.Duration
	// the bound on each grafana api request, 10 s so a hung grafana fails the
	// directory rather than hold the request. zero waits without bound
	RequestTimeout time.Duration
	// the most bytes read of one grafana api response, 4 MiB, far above a page
	// of either api. a longer response does not parse, which fails the fetch
	ResponseByteLimit int64
	// public dashboards per page of grafana's public dashboards list. positive
	ListPageSize int
	// dashboards per page of grafana's search for the unlisted tag, grafana's
	// default search limit. positive
	SearchPageSize int
	// the most pages read of the list and of the search. a search that has
	// more fails the fetch, so no unlisted dashboard is left on an unread
	// page; a longer list is cut short, which only lists fewer. positive
	MaxPages int
}

func defaultPublicIndexSettings() *publicIndexSettings {
	return &publicIndexSettings{
		CacheTtl:          30 * time.Second,
		RequestTimeout:    10 * time.Second,
		ResponseByteLimit: 4 * 1024 * 1024,
		ListPageSize:      100,
		SearchPageSize:    1000,
		MaxPages:          1000,
	}
}

type publicDashboard struct {
	AccessToken  string `json:"accessToken"`
	Title        string `json:"title"`
	DashboardUid string `json:"dashboardUid"`
	IsEnabled    bool   `json:"isEnabled"`
}

type publicIndex struct {
	grafanaUrl    *url.URL
	adminPassword string
	settings      *publicIndexSettings
	httpClient    *http.Client

	mu         sync.Mutex
	cached     []publicDashboard
	cachedAt   time.Time
	haveCached bool
}

func newPublicIndex(grafanaUrl *url.URL, adminPassword string) *publicIndex {
	return newPublicIndexWithSettings(grafanaUrl, adminPassword, defaultPublicIndexSettings())
}

func newPublicIndexWithSettings(grafanaUrl *url.URL, adminPassword string, settings *publicIndexSettings) *publicIndex {
	return &publicIndex{
		grafanaUrl:    grafanaUrl,
		adminPassword: adminPassword,
		settings:      settings,
		httpClient:    &http.Client{Timeout: settings.RequestTimeout},
	}
}

// list returns the listed public dashboards, enabled and not unlisted, sorted
// by title and cached for the settings' CacheTtl. on a fetch error the cache
// is served if present: it holds only a complete fetch, unlisted dashboards
// left out, so a failure never lists a dashboard that fetch left out
func (self *publicIndex) list() ([]publicDashboard, error) {
	self.mu.Lock()
	if self.haveCached && time.Since(self.cachedAt) < self.settings.CacheTtl {
		cached := self.cached
		self.mu.Unlock()
		return cached, nil
	}
	self.mu.Unlock()

	dashboards, err := self.fetch()
	if err != nil {
		self.mu.Lock()
		defer self.mu.Unlock()
		if self.haveCached {
			return self.cached, nil
		}
		return nil, err
	}

	self.mu.Lock()
	self.cached = dashboards
	self.cachedAt = time.Now()
	self.haveCached = true
	self.mu.Unlock()
	return dashboards, nil
}

// fetch reads the enabled public dashboards from grafana's public dashboards
// api, then the uids of the dashboards tagged unlisted from its search api,
// and returns the public dashboards that are not unlisted.
//
// the search reads after the list: load-defaults saves a dashboard, tags
// included, before it publishes the dashboard, so a share the list returns
// already has its tags saved when the search reads them. a failed or
// unreadable response from either fails the whole fetch
func (self *publicIndex) fetch() ([]publicDashboard, error) {
	get := func(requestUrl string, what string) ([]byte, error) {
		request, err := http.NewRequest(http.MethodGet, requestUrl, nil)
		if err != nil {
			return nil, err
		}
		request.SetBasicAuth("admin", self.adminPassword)
		response, err := self.httpClient.Do(request)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, self.settings.ResponseByteLimit))
		response.Body.Close()
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s (%d)", what, response.StatusCode)
		}
		return body, nil
	}

	enabled := []publicDashboard{}
	// page through the list
	for page := 1; page <= self.settings.MaxPages; page += 1 {
		listUrl := fmt.Sprintf("%s/api/dashboards/public-dashboards?page=%d&perpage=%d", self.grafanaUrl.String(), page, self.settings.ListPageSize)
		body, err := get(listUrl, "list public dashboards")
		if err != nil {
			return nil, err
		}
		var list struct {
			PublicDashboards []publicDashboard `json:"publicDashboards"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		for _, d := range list.PublicDashboards {
			if d.IsEnabled && d.AccessToken != "" {
				enabled = append(enabled, d)
			}
		}
		if len(list.PublicDashboards) < self.settings.ListPageSize {
			break
		}
	}

	// every hit of the tag search counts as unlisted, whatever tags it
	// reports, so a search that ignored the tag would hide too much rather
	// than too little
	unlistedDashboardUids := map[string]bool{}
	for page := 1; ; page += 1 {
		if self.settings.MaxPages < page {
			return nil, fmt.Errorf("search unlisted dashboards: more than %d pages", self.settings.MaxPages)
		}
		query := url.Values{}
		query.Set("type", "dash-db")
		query.Set("tag", publicIndexUnlistedTag)
		query.Set("limit", strconv.Itoa(self.settings.SearchPageSize))
		query.Set("page", strconv.Itoa(page))
		body, err := get(fmt.Sprintf("%s/api/search?%s", self.grafanaUrl.String(), query.Encode()), "search unlisted dashboards")
		if err != nil {
			return nil, err
		}
		var hits []struct {
			Uid string `json:"uid"`
		}
		if err := json.Unmarshal(body, &hits); err != nil {
			return nil, err
		}
		// a json null leaves hits nil where an empty result is []
		if hits == nil {
			return nil, errors.New("search unlisted dashboards: no result list")
		}
		for _, hit := range hits {
			if hit.Uid == "" {
				return nil, errors.New("search unlisted dashboards: a hit has no uid")
			}
			unlistedDashboardUids[hit.Uid] = true
		}
		if len(hits) < self.settings.SearchPageSize {
			break
		}
	}

	listed := []publicDashboard{}
	for _, d := range enabled {
		if !unlistedDashboardUids[d.DashboardUid] {
			listed = append(listed, d)
		}
	}
	slices.SortFunc(listed, func(a publicDashboard, b publicDashboard) int {
		return strings.Compare(a.Title, b.Title)
	})
	return listed, nil
}

func (self *publicIndex) serveHtml(w http.ResponseWriter, r *http.Request) {
	dashboards, err := self.list()
	if err != nil {
		warp.Err.Printf("Public stats index error (%s)\n", err)
		http.Error(w, "Stats unavailable.", http.StatusBadGateway)
		return
	}

	var b strings.Builder
	b.WriteString(publicIndexHead)
	if len(dashboards) == 0 {
		b.WriteString(`<p class="empty">No public dashboards yet.</p>`)
	} else {
		b.WriteString("<ul>")
		for _, d := range dashboards {
			fmt.Fprintf(&b, `<li><a href="/public-dashboards/%s">%s</a></li>`,
				url.PathEscape(d.AccessToken), html.EscapeString(d.Title))
		}
		b.WriteString("</ul>")
	}
	b.WriteString(publicIndexFoot)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(b.String()))
}

const publicIndexHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>urnetwork stats</title>
<style>
:root { color-scheme: light dark; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1.25rem; line-height: 1.5; }
h1 { font-size: 1.4rem; margin: 0 0 0.25rem; }
p.sub { margin: 0 0 1.5rem; opacity: 0.7; font-size: 0.95rem; }
ul { list-style: none; padding: 0; margin: 0; }
li a { display: block; padding: 0.85rem 1rem; border: 1px solid rgba(127,127,127,0.3); border-radius: 0.5rem; margin-bottom: 0.6rem; text-decoration: none; color: inherit; font-weight: 500; }
li a:hover { border-color: rgba(127,127,127,0.7); }
p.empty { opacity: 0.6; }
footer { margin-top: 2rem; font-size: 0.8rem; opacity: 0.5; }
footer a { color: inherit; }
</style>
</head>
<body>
<h1>urnetwork stats</h1>
<p class="sub">Public, read-only. No login required.</p>
`

const publicIndexFoot = `
<footer>JSON feed: <a href="/stats.json">/stats.json</a></footer>
</body>
</html>
`
