# warp grafana

Self-hosted logging and stats for warp: a grafana + loki + mimir + alloy
bundle behind a go http front, running on every service host. Each host
serves the grafana ui and the loki/mimir apis, ships its own docker container
logs to the local loki, and receives stats pushed by the services on the
host. Log chunks and stats blocks are stored in a single node minio.

```
containers --docker api--> alloy (in bundle) --push--> local loki
services --push /metrics/job/...--> 127.0.0.1:<local_port> --> go front --> local mimir
                                                          |
<env>-grafana.<domain> (lb, tls) --> go front (basic auth from vault grafana.yml)
       /status | /loki/... | /metrics/job/... | /prometheus/... | /stats | / (grafana ui)
                                                          |
                                loki + mimir rings over the host lan (settings.yml routes)
                                                          |
                                                   minio s3 (loki + mimir buckets)
```

- `warpctl logs <env> <service>` queries loki through the lb (`--source=cloudwatch` still reads cloudwatch).
- Services publish stats with the prometheus client push package to the local
  publish port (`local_port` in grafana.yml) every 15s, keyed by
  {env, service, block, host} (see server/grafana.go in the server repo).
  The go front stamps the receive time and forwards to mimir as remote write
  (see push.go), so series go stale when a service stops pushing —
  no pushgateway staleness.
- Default dashboards load with `bringyourctl grafana load-defaults`
  (server repo, urnetwork folder).
- Browse and filter every Loki stream under **Drilldown > Logs**. The
  checksum-pinned Grafana Logs Drilldown plugin is baked into the image,
  provisioned against `warp-loki`, and linked from the `urnetwork / service
  logs` dashboard. Use its **Open in Explore** action whenever a raw LogQL
  query is more useful than point-and-click filtering.
- Alert rules (grafana unified alerting) are file provisioned: the yamls in
  `grafana/alerting/` are embedded in the go front and written to
  `provisioning/alerting/` at container start, so they re-provision on every
  deploy ("urnetwork alerts" folder, read only in the ui — edit the yaml and
  redeploy). Rules carry a `severity` label (`page` | `warn`).
  This includes contract-failure rate rules backed by the bounded
  `urnetwork_connect_contract_failures_total` counter; the corresponding
  application logs are rate-limited exemplars and must not be used to
  reconstruct failure rates.
- Mimir recording rules pre-aggregate the heaviest dashboard panels: the
  yamls in `grafana/recording/` are embedded in the go front and written to
  the ruler's local rule store (`/run/warp-grafana/mimir-rules/anonymous/`)
  at container start, so they too change only with a deploy. The ring gives
  each group to one ruler, which evaluates it every minute (Mimir's 1m
  evaluation delay stamps each sample a minute back). Each rule keeps only
  the labels its panel uses; `recording_rules_test.go` checks with promtool
  that each recorded panel returns what its raw query did. A panel switches
  to a recorded series only once the rule has the panel's default range of
  history, so no range shows a gap.
- Contact points and the notification-policy tree are not file provisioned.
  They live in the env postgres, so they survive redeploys, and stay editable
  in the ui. `bringyourctl grafana reconcile-alerting` (server repo; also run
  by `load-defaults`) writes them through Grafana's provisioning API: the
  `urnetwork-default` contact point, a Slack integration whose webhook is
  vault `monitor.yml` `alerts.slack_webhook_url`, is the default receiver for
  every alert no child route matches. The canonical competition warn/page child
  route uses that same existing main receiver; support@ur.xyz remains the
  competition incident owner in rule labels and operational records, not a
  separately provisioned email transport. Unrelated/manual routes and existing
  contact points, including any historical email contact, remain untouched.
  With an empty webhook it leaves the default receiver alone and warns when
  that receiver has no integrations. `bringyourctl grafana test-alert` sends a
  test notification through Grafana's stored Slack integration. An email
  contact point delivers only while grafana.ini has an `[smtp]` section (see
  "Email transport" below); without one it accepts alerts and sends nothing.
  Reconciliation refuses an unconfigured native main integration rather than
  creating a dead email destination. Configured routing is not
  notification-delivery proof; any real test notification requires its own
  explicit operator approval.
- **Alertmanager high availability**: the Grafanas of the ring hosts cluster
  their alertmanagers (grafana.ini `[unified_alerting]` `ha_*`, rendered by
  `renderUnifiedAlertingSection`), so a notification goes out once instead
  of once from every host. Every Grafana still evaluates every rule; the
  alertmanagers gossip their notification logs and silences, and each waits
  its cluster position times `ha_peer_timeout` (15 s) before it sends. Each
  advertises the route address at port 6495 (tcp and udp), which the go front
  owns with SO_REUSEPORT like the ring ports and forwards from allowlisted
  ring peers to grafana's gossip listener. That listener binds the route
  address, not loopback, because memberlist sends its udp from its listening
  socket. It takes 6496 or 6497, whichever is free on the route address when
  the container starts, so the old and new containers of a redeploy each hold
  one. It must not be a warp port: warpctl DNATs every warp port for every
  local address but loopback, so a front dial to `<route address>:<warp
  port>` lands on the docker network ip, where nothing listens. Until
  2026-11-20 the listener took grafana's warp-allocated http port, and no
  join ever got through. The proxy hosts reserve 6495-6497 in
  `ip_local_reserved_ports` (xops inventory.yml); reserve a port there before
  a deploy that first binds it. A silence made in the ui now holds on every
  host. Read each Grafana's view of the cluster at
  `/api/alertmanager/grafana/api/v2/status` (`cluster.status` and
  `cluster.peers`, as the admin).
- Grafana state (dashboards, users) lives in the env postgres. Loki and mimir
  data lives in minio. Alloy read positions live in the mount_data volume.
  The containers are otherwise stateless and can be redeployed freely: loki
  and mimir flush to minio on stop, and the replication factor covers unclean
  stops.
- **Supervision**: the front restarts a loki or mimir process that has failed
  its `/ready` for 10 minutes, because a wedged child never exits (SIGNALS.md
  11.13). Loki is the exception while it replays its WAL and the replay
  advances, with recovered bytes or entries, or flushed chunks, growing
  between the 30 s probes. Its WAL stays in the container across process
  restarts, and a large one replays for longer than 10 minutes: on
  2026-11-06 edge-0's 33 GB WAL, left by flushes that failed on the MinIO
  quota, was killed mid-replay every 10 minutes. A replay that stops
  advancing is restarted like any other wedge.
- **Log retention**: the compactor leader (one Loki, chosen by its ring)
  removes expired chunks from the index, writes a mark for each, and deletes
  the chunks 2 hours later. The marks live in the loki bucket under
  `deletion-markers/`, so a redeploy or a new leader picks them up. Until
  2026-11-06 they were on the container's disk, and each redeploy lost the
  pending ones. Their chunks stayed in the bucket with no index entry, which
  is why it held 1.03 TiB under 168h retention. Retention also writes to the
  bucket, so at its hard MinIO quota it fails and the bucket cannot shrink.
- **Metrics across redeploys**: a deploy replaces every Mimir ingester at
  once, and each new one starts with an empty head. The TSDB directory stays
  inside the container on purpose: warpctl starts the new container before it
  drains the old one, and Mimir opens the TSDB without a lock file, so a
  shared host path would put two ingesters on one WAL. The old ingesters flush
  their heads to minio on stop. The queriers read every time range from the
  store-gateways as well as from the ingesters (`query_store_after` and
  `ignore_blocks_within` are 0). The flushed history is readable once the
  compactor's next bucket-index update lists it (`cleanup_interval: 2m`) and
  the store-gateways' next sync loads it (`sync_interval: 2m`), within about
  6 minutes of the deploy. The same two intervals bound every new block: a
  querier fails a query on a block uploaded more than 3 × `sync_interval`
  ago that no store-gateway serves yet, so a store-gateway must load it
  sooner. With a 5-minute cleanup and a 1-minute sync it could not, and alert
  rules went to Error a few minutes after each two-hourly ingester block
  (2026-12-14 to 12-17). With Mimir's defaults, the 12 hours
  before each deploy stayed unreadable until they were 12 hours old. A head
  that cannot reach minio when its container stops is lost: history is
  missing for parts of 2026-10-11 and 2026-10-12, when edge-6's full minio
  refused writes.
- `warpctl service run` starts every container with the `local` docker log
  driver (rotated files on the host, `docker logs` works), and the bundled
  alloy ships the logs to loki. Grafana is the only log destination.

## Public dashboards

Dashboards tagged `public` (in the dashboard json `tags`, see server/grafana)
are published as grafana public dashboards — read-only, no login — by
`bringyourctl grafana load-defaults`. The go front serves a directory of them:

- `<env>-grafana.<domain>/stats` — html list linking to each read-only dashboard
- `<env>-grafana.<domain>/stats.json` — json feed (title, uid, accessToken, view
  url, and grafana public data api url per dashboard; `Access-Control-Allow-Origin: *`
  so other sites can consume it)

Each public dashboard is served by grafana at `/public-dashboards/<accessToken>`,
and its data is queryable without login under `/api/public/dashboards/<accessToken>`.
The `/stats` directory is read live from grafana's public dashboards api (admin
credentials from grafana.yml), cached ~30s. Grafana public dashboards do not
support template variables, so public dashboards use fixed queries (no
`$env`/`$service`/... selectors) — they are separate dashboards from the
internal ones.

A public dashboard also tagged `unlisted` is published the same way, but
`/stats` and `/stats.json` leave it out: only those given its link find it.
`load-defaults` prints its link under "Unlisted public dashboards". The
directory reads the unlisted dashboards from grafana's search api
(`/api/search?type=dash-db&tag=unlisted`) on every refresh and fails closed:
if that search fails, a refresh lists nothing (a failed refresh still serves
the last complete one, which had its unlisted dashboards left out). Deploy
this front before publishing a dashboard tagged `unlisted`: an older front
lists every public dashboard.

## One time setup

1. Postgres (hostname from settings.yml `env_vars.BRINGYOUR_POSTGRES_HOSTNAME`),
   with the password from `vault/<env>/grafana.yml`:

    ```sql
    create user grafana with password '<postgres.password>';
    create database grafana owner grafana;
    ```

2. MinIO on the storage host (on Main, edge-5: one erasure set over
   `/mnt/blob1/minio` to `/mnt/blob4/minio`, port 23900 on the lan ip):

    ```
    cd xops/main/ansible
    ./run-minio-clusters.sh
    ```

3. DNS: `<env>-grafana.<domain>` resolves to the lb ips like any exposed
   service. The wildcard tls cert already covers the name.

4. Units: regenerate and install the systemd units
   (`warpctl service create-units <env>`) so the new grafana units exist on
   the hosts, then enable them.

## Deploy

On Main, the Go front reads `api_key` from the scoped runtime mount
`vault/main/carto.yml` and configures Grafana's default Geomap baselayer as
CARTO XYZ tiles. The key is not part of the image or ordinary config. Stage
`carto.yml` on every Grafana host and install the `services.yml` unit changes
that mount it **before** deploying a Grafana image with this feature; Main
fails startup if the scoped file or key is absent. Other environments retain
their existing baselayer. Tile requests run in the viewer's browser, so this
is a browser-visible map key: restrict it to the Grafana domains and an
appropriate CARTO quota, not a server-only credential.

```
warpctl stage version next release --message="grafana"
warpctl build <env> grafana/Makefile
warpctl deploy <env> grafana latest --percent=100
```

## Email transport

Grafana sends email (email contact points, such as the settlement pages'
email integration) only through grafana.ini `[smtp]`. The front renders it
from the `smtp` section of the scoped vault `grafana.yml`
(`/srv/warp/secrets/grafana.yml`), never from ordinary config, which fails
startup if it carries one (`smtp.go`):

```yaml
smtp:
  enabled: true
  host: email-smtp.us-west-1.amazonaws.com
  port: 587
  user: <SES SMTP user name>
  password: <SES SMTP password>
  from_address: <an address of a verified SES identity>
  from_name: URnetwork Grafana
  startTLS_policy: MandatoryStartTLS
```

- `port` defaults to 587, `startTLS_policy` to `MandatoryStartTLS`, its only
  accepted value, and `skip_verify` is always false: the credential is sent
  only over TLS to a verified server. `from_name` is optional.
- Without the section, with `enabled: false`, or with a section that is
  incomplete or invalid, grafana.ini has no `[smtp]` and Grafana starts
  without email, as before. The container log says which: on, off, or which
  fields are wrong. No log line carries the user name or password.
- The values go into grafana.ini inside `"""` quotes, so `;` and `#` stay part
  of a value. A value with a line break, `"""`, or Grafana's expansion syntax
  (`${...}`, `$__name{...}`) is refused.
- Turning it on, off, or to another sender is a vault delivery of
  `grafana.yml` to the Grafana hosts and a Grafana restart (a roll); no config
  release. A front built before this section existed ignores the key, so the
  vault may carry it before the roll.
- `bringyourctl grafana reconcile-alerting` (server) reads Grafana's
  `/api/admin/settings` and warns while `[smtp]` is off.

## Cloudwatch

Cloudwatch is no longer a log destination: containers switch from the
`awslogs` driver to the `local` driver as they redeploy with the new warpctl.
The history remains readable with `warpctl logs --source=cloudwatch`.
Once all containers have rolled, the aws creds can be removed from the
docker systemd drop-ins on the hosts.

## Notes

- **Topology**: the bundle runs on all lb hosts (plus the `host_services`
  hosts). The loki ring membership follows settings.yml `routes`
  automatically; instances join and leave the ring on deploy. Keep
  `loki.replication_factor` (grafana.yml) at 3 with 3+ hosts.
- **Redeploys**: the single block updates all hosts within the same deploy
  polling window, so restarts overlap rather than roll. The service declares
  ports 80 (go front), 3000 (grafana ui), and 3101 (loki http) in
  services.yml, and warp allocates unique internal ports per deploy for all
  three (WARP_PORTS) — so the old and new containers never collide, with no
  SO_REUSEPORT needed. The go front additionally serves the stable publish
  address `:3100` (all interfaces) with SO_REUSEPORT, so the old and new
  containers both hold it during the overlap, each proxying to its own loki.
  The gossip/grpc ports stay fixed, so the new loki joins the ring only after
  the old container stops — deliberate, since two lokis on one host would
  collide on the ring identity. Alloy (also serialized on its fixed http
  port, protecting its positions file) resumes from the positions volume and
  backfills any gap from the docker log files.
- **Ports**: service ports 80/3000/3101/3201 are warp allocated per deploy.
  On the route net the go front owns the fixed ring ports, loki grpc 6490,
  mimir grpc 6491, loki gossip 6492 and mimir gossip 6493, and the
  alertmanager gossip 6495, each forwarded to a child listener unique to the
  container: loki's and mimir's on loopback at warp-allocated ports, the
  alertmanager's on the route address at 6496 or 6497. They sit outside the
  warp `external_ports`/`internal_ports` ranges and below the edges' local
  port range, and the proxy hosts, whose local port range starts at 1024,
  reserve them (xops inventory.yml `ip_local_reserved_ports`). Minio
  23900/23901 are fixed. The stable publish address is
  `:<local_port>` from grafana.yml (default 3100), bound only to loopback, the
  host's LAN route, and exact `publish_routes` addresses — on-host services
  publish to `127.0.0.1:<local_port>`, local infrastructure publishes to a
  Grafana host's LAN IP, and offsite infrastructure such as Planetoid uses its
  VPN IP. Push routes require a configured service credential on every bind;
  query routes remain loopback-only. If the warp port ranges ever grow, keep
  the fixed ports out of them.
- **Ingest limits**: the bundle raises loki defaults (16MB/s per tenant,
  5MB/s per stream, 20000 entries per query page). Tune in `grafana/main.go`.
  `mimir.max_global_series_per_user` in `grafana.yml` sets the in-memory
  series admission limit per tenant across the cluster, before replication.
  Omit it to keep Mimir's default, or explicitly set `0` to disable the limit.
  Main sets it to 2,000,000; with six writable ingesters and replication factor
  3 this corresponds to 1,000,000 series per ingester. Higher actual series
  counts consume more ingester memory; check host headroom during rollout.
  `mimir.ingestion_rate` (samples/s, default 10000) and
  `mimir.ingestion_burst_size` (default 200000) set the tenant's distributor
  token bucket. Each distributor admits the rate divided by the healthy
  distributors, and publishers reach the distributor co-located with their
  front, so size the rate for the busiest distributor plus a rollout overlap,
  not for the fleet sum. Requests over it are discarded as `rate_limited`.
  The burst applies whole on each distributor and must be at least the rate
  (Mimir's burst factor is likewise at least 1); the render fails otherwise,
  counting Mimir's default for an omitted setting. Main sets 160000 samples/s
  (22857/s per distributor across seven) with a 3,200,000 burst, Mimir's default
  20 s burst-to-rate proportion. The rate and the series limit take effect
  only when the children restart, so redeploy the grafana block after a
  config push: the 160000 of 2026-11-30 waited for a roll, and until then each
  distributor admitted 9143/s of the 8500-9100/s an edge pushed without its
  two taskworkers (6600/s more at their size of 2026-12-02).
- **Stats push limits**: a push is the whole registry of one process, so a
  refused one is every metric of that process. The front takes a body of up
  to 16 MiB (`statsPushSettings.MaxBodyBytes` in `grafana/push.go`, the only
  limit on it: the routes add none), about 195,000 series in the protobuf the
  services send, and 64 MiB of bodies at once, which bounds the memory pushes
  take to about 700 MB. A push over the limit is answered 413 with the limit,
  one that does not fit 503, and one mimir refuses 502. On 2026-12-03 nine of
  ten taskworkers had no metrics for hours: their registries had grown past
  the 4 MiB the routes then admitted, and the handler's own 8 MiB never
  applied. The process logs the answer when its pushes start to fail and
  every 10 minutes while they do (`[stats]push error`).
  The front counts what it answers in its own metrics (`grafana/push_metrics.go`,
  job `grafana`): pushes accepted and refused by job class and reason, the
  largest body and series count by job class, and the processes that push and
  have every push refused, by job class and block. Nothing in them names a
  process. `alerting/stats-push.yml` warns on refusals for size or rate that go
  on for 5 minutes and on a job class over half of the limit, pages on a process
  that runs and has had no metrics for 10 minutes, and warns on a service block
  whose hosts stop reporting `urnetwork_build_info`. A refusal in the front's log
  is `Stats push refused` when it is the front's own and `Stats push rejected`
  when it is mimir's; the monitor reads the second in a fixed schema.
- **Retention and storage caps**: `loki.retention` in grafana.yml (default
  744h = 31 days) is enforced by the loki compactor, and
  `mimir.retention` (default 2160h) by the mimir compactor — retention is
  time based (loki and mimir have no size based retention).
  `loki.max_storage` / `mimir.max_storage` in grafana.yml set hard minio
  bucket quotas, applied by `run-minio-clusters.sh` (rerun it after changing
  them). Main sets neither (owner, 2026-11-07): minio enforces a quota against
  its scanner's usage figure, which on edge-5 lags by days behind the blob
  bucket, and a loki bucket at its quota deadlocks retention, which must upload
  a rewritten index before it can mark chunks. With `loki.max_storage` unset
  the playbook clears any loki quota; the monitor's drive-runway checks are the
  disk backstop. When a quota is reached minio rejects new writes and ingestion
  degrades until retention frees space — so size retention to stay well below
  any quota you set. MinIO runs on one host: its erasure set survives failed
  drives, not the loss of the host, so back up the buckets if history matters.
- **Loki push limits**: pushes older than 168h are rejected, and out of order
  entries are accepted within ~1h per stream. A host that was down for longer
  backfills what fits these windows.
- **Metrics later**: the bundled alloy is the natural place for prometheus
  collection (prometheus.exporter.unix / cadvisor + remote_write) when a
  metrics store is added.
