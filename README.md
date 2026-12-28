# warp
Warp control. Fluid iteration and zero downtime continuous release on any server (colo+cloud).

```
warpctl stage version local
warpctl build <env> <service>/Makefile
warpctl deploy <env> <service> latest-local --percent=50
```


## Overview

The goal of warp is to enable developers to deploy fast on any server (colo+cloud) with best practices and tools that enable no downtime. Best practices include redundancy, rolling deployments, and uniform dev and production environments. Using the `warpctl` tool on your dev machine and servers gives you a standard workflow:

0. Develop and test locally
1. Stage a version
2. Build services
3. Gradually deploy services to an environment
4. Validate and run deployed services in an environment

The `warpctl` tool installs as a systemd unit on your hosts for each service block. A service have one or more blocks that allow it to be validated and gradually deployed. See the services.yml section for more details.


## Get started

Requires Go 1.27.5

Build the `warpctl` tool, add it to the PATH.

```
cd warpctl
make
export PATH="$PATH:$(pwd)/build"
warpctl
```

```
export WARP_HOME=/my/project/home
warpctl init --docker_namespace=<docker_namespace>
```

On your dev machine, WARP_HOME will typically be your project home. More advanced users can place the `vault`, `config`, and `site` directories anywhere (using `warctl init`), but to get started create these directories in the default place under WARP_HOME:

```
$WARP_HOME
	config/
	  local/ # this is the env name
	    # add files that your services read to configure their behavior
	  myfirstenv/
	vault/
	  local/
	    services.yml
	  myfirstenv/
	   	services.yml
      tls/
        star_mydomain_com/
          star_mydomain_com.pem
          star_mydomain_com.key
	site/
	  # add files specific to this host
```

## services.yml

All deployment configuration comes from a single file `$WARP_VAULT_HOME/<env>/services.yml`. Edit `vault/local/services.yml` inside an env to define the services and hosts for the local env.

[An example services.yml](warpctl/config-sample/services.yml):

```yml
# hostnames use reverse flattened notation,
# e.g. "service.canary.primary.example" has hostname canary-service.primary.example
# this must be done for wildcard certs of the domain which cover only one level

domain: primary.example
hidden_prefixes:
    - example-hidden-prefix-1
    - example-hidden-prefix-2
# lb uses the same hidden prefixes unless specified below
lb_hidden_prefixes:
    - example-lb-hidden-prefix-1
    - example-lb-hidden-prefix-2
# if false, the tls dir is named `domain` and must have SAN of each host
# tls_wildcard: true

versions:
# append new versions to the top
# The head version is the latest spec, but older versions are needed to keep the ports consistent with the following rules.
# These rules are needed in the case when a single live host is updated across many versions,
# which takes in account running services deployed in various cadence and router forwarding to the host.
# RULES:
# 1. Once an internal port is associated to a service-block, it can never be associated to another service-block.
# 2. Each service-block-<serviceport> has a fixed external port that will never change.
#    If the port is removed from the exteral ports list, that is a config error.
# 3. An lb-block has a fixed routing table that will never change 
# 4. An internal port can't use a port ever used by as an external; and vice-versa
-   external_ports: 80,443,7000-7200
    internal_ports: 7201-9000
    routing_tables: 100-120
    parallel_block_count: 30
    services_docker_network: warpservices
    lb:
        ports:
            - 80
            - 443
        # udp_ports:
        #     - 8000
        interfaces:
            # each <host>-<interface> is a block
            ex-us-tst-1-edge-0.primary.example:
                en0:
                    docker_network: warpen0
                    concurrent_clients: 753664
                    cores: 92
                    external_ports:
                        # <externalport>: <port> forces an external port
                        80: 80
                        443: 443
                    # this follows the convention at http://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req
                    # rate_limit:
                    #     requests_per_second: 5
                    #     burst: 50
                    #     delay: 25
            # a transparent ("direct lb") interface runs no lb: the host-pinned
            # services bind its addresses themselves. It is not an lb block
            # (no lb deploy, version record or nginx config), and it takes
            # none of the lb settings above. Its unit warp-<env>-lb-<interface>
            # only keeps the interface's routing table and masquerade in place
            # for those services.
            # ex-us-tst-1-proxy-0.primary.example:
            #     en0:
            #         transparent: true
            #         docker_network: warpen0
    services:
        web:
            # if defined, this is the url of the web app
            cors_origins:
                - https://primary.example
            # set to no if this service does not have a standard /status route
            # status: no
            # expose these hostnames as aliases for the service.
            # The aliases must be covered by the same tls cert as the domain
            # expose_aliases:
            #     - primary.example
            # (default true) if false, no entry is created for <env>-<service>.<domain>
            # exposed: false
            # (default true) if false, no route is created for <env>-lb.<domain>
            # lb_exposed: true
            # if no hosts list, all lb hosts are used
            # hosts:
            #   - ex-us-tst-1-edge-0.primary.example
            # exact routes the lb limits per address in a zone of their own,
            # at their own rate and burst, instead of the interface's shared
            # rate_limit zone (the exclude_subnets stay exempt). For a route
            # whose legitimate rate is far above every other route's.
            # route_rate_limits:
            #     -   path: /connect/control
            #         requests_per_minute: 12000
            #         burst: 6000
            # the limit of the whole service: the lb counts its requests per
            # address in a zone of the service's own, service_<service>, in
            # place of the interface's shared rate_limit zone (the
            # exclude_subnets and the lb's status paths stay exempt). A route
            # in route_rate_limits is counted in its own zone instead, once.
            # The lb hosts' /by/ routes stay in the shared zone. Needs an
            # exposed service with port 80. With no burst, a request sooner
            # than the rate's interval after the last is refused.
            # service_rate_limit:
            #     requests_per_minute: 3000
            #     burst: 1000
            # (default false) says that no log may hold this service's query
            # strings, as its urls may carry what none may. The lb's access log
            # writes every request, on every host, as its method, path and
            # protocol, never its query string, and nginx's error entries drop
            # every query, so the key changes nothing in the lb's config today.
            # log_uri: true
            # path prefixes of this service the lb serves only to the sources
            # listed, answering every other source 403 before the service sees
            # the request, on every name the service is served by and the lb
            # hosts' /by/ routes. Each prefix begins and ends with /, and each
            # source is a cidr block; none lists no source. For routes only the
            # site's own blocks call, such as the sidecar's /internal/gate/.
            # internal_routes:
            #     prefixes:
            #         - /internal/gate/
            #     allow_subnets:
            #         - 198.51.100.0/24
            #         - "2001:db8::/32"
            # the block's environment. ${WARP_DOMAIN} in a value is written out
            # as the primary domain, which every block is also handed as
            # WARP_DOMAIN, when the unit is rendered, e.g. another service's
            # url on the env's own domain; any other ${...} is left to systemd.
            # env_vars:
            #     UR_API_URL: "https://api.${WARP_DOMAIN}"
            ports:
                - 80
            # udp_ports:
            #     - 8000
            # public udp ports this service owns on each of its `hosts`, with no
            # lb in front. Requires a hosts list. Each one allocates a host port
            # exactly like `ports`, and warp DNATs the public port to it on the
            # host interface, the same rule it uses for the lb interfaces. The
            # container reads the mapping from WARP_PORTS and must never bind
            # the public port itself. The lb on those hosts stops publishing the
            # port on udp, and keeps publishing it on tcp.
            # external_udp_ports:
            #     - 443
            #     - 4053
            # public udp ports aliased to one of the external_udp_ports on the
            # same host dnat, like the lb's udp_forward_ports, on both address
            # families. The router in front only admits the public port.
            # external_udp_forward_ports:
            #     53: 4053
            # public tcp ports this service owns on each of its `hosts`, the tcp
            # twin of external_udp_ports: the same allocation, interface DNAT
            # and router rule, and the lb on those hosts stops publishing the
            # port on tcp. A dns edge owns 53 on both protocols, which the
            # router admits as one tcp_udp rule. Needs a transparent interface
            # on each host, as external_udp_ports does. There are no tcp
            # aliases.
            # external_tcp_ports:
            #     - 53
            blocks:
                - beta: 1
                - g1: 24
                - g2: 25
                - g3: 25
                - g4: 25
            # the core limit of each block's containers, their GOMAXPROCS
            # (unit flag --core-limit). If not set, no limit.
            # cores: 16
            # settings that replace the service's own on one block, e.g. a
            # GOMAXPROCS a/b. A block without an entry keeps the service's
            # settings. They are rendered into the block's unit, so they take
            # effect when the unit is installed and the block restarted. To
            # regenerate one block's units only:
            #   warpctl service create-units <env> <service> <block> --out=<dir>
            # block_overrides:
            #     g4:
            #         cores: 10
            # settings that replace the service's own on one host, keyed by the
            # host as `hosts` lists it, so a host-pinned service needs a hosts
            # list. `interface` places the service beside one front of the
            # host rather than behind it: the service gets that interface's
            # units (`<service>-<interface>`, with the interface's routing
            # table, docker network and fwmark, as on a transparent interface)
            # and no plain units there, no front of the host (nginx or lb_alt)
            # proxies it, the router in front opens its public_ports on the
            # interface, and the host's expose aliases resolve to the
            # interface's addresses. A host-pinned service with public_ports
            # on a host whose lb interfaces all run a front must name one.
            # `memory_limit` and `cores` replace the service's on that host; a
            # block override's cores still win for its block.
            # host_overrides:
            #     ex-us-tst-1-edge-0.primary.example:
            #         interface: en0
            #         memory_limit: 28GiB
            #         cores: 8

```


## What is config?

`warpctl` allows injecting config into service blocks. Config are like hard coded configuration that your services read. This can be anything that tunes the behavior of the services, for example ML weights or performance parameters.

Instead of creating new service versions to deploy new configurations, new config is injected into existing versions using the config-updater. This is like changing the command line args but for all the config files.

A new config version restarts every running service that mounts config, so it takes effect at once. A release does not want that, because its rollout redeploys every block anyway: it builds the config-updater with `warpctl build <env> warp/config-updater/Makefile --config_restart=no`, which writes `config-updater.yml` (`restart: false`) into the config version. A running block then keeps its current config until its own next deploy, whatever its service version, and that deploy brings the new config with it. This includes blocks the rollout skips, such as a hand-deployed build that stamps newer than the release: they take the config at their next deploy rather than restarting for it. The one exception is a block already on exactly the config's version (the release's deploy landed before the config reached its host), which restarts once for it. Config built without the flag, e.g. pushed by hand, restarts services as before.

Each host keeps every config version it was given as a whole directory. A file that did not change since the newest version on the host is a hard link to that version's file, and only the other files are copied. So never edit a file of a published version on a host: that would change it in the other versions that link to it, and editors such as `vim` and `nano` do write into the linked file. Deleting a whole version is safe. `config/all/models/`, whose files are several GB, is in a layer of its own in the config-updater image, so a host pulls and stores it again only when the models change. The `community` env gets no models.


### Changing one switch on running services

A running block never sees a config version newer than the one it started with, so an edit of `config/<env>/sidecar.yml` closes nothing by itself. One switch is changed like this:

1. Change it in `config/<env>/sidecar.yml`, and build and deploy the config so that nothing restarts: `warpctl build <env> warp/config-updater/Makefile --config_restart=no`, then `warpctl deploy <env> config-updater <version> --percent=100 --timeout 0`. Never leave out `--config_restart=no`: without it every block on every host restarts at once.
2. On each host, wait until `$WARP_HOME/config/<version>` is there (`Config version ... is complete.` in the log of `warp-<env>-config-updater-main`).
3. On that host, restart only the blocks that read the switch: `sudo systemctl restart warp-<env>-<service>-<block>`. The new container starts on the newest config version, and the old one drains. Go host by host when opening. When closing in an emergency don't wait for a slow host: do steps 2 and 3 on each host by itself.

A config version can't be taken back: the newest one on the host always counts, also for a container that restarts on an older release. To go back, build a new config version with the old content.

### Live switches

For the switches that open and close the sidecar's services there is a quicker way than the one above, once every host's `warpctl` and every service has it:

```
warpctl switches close <env> <switch>... --why=<why>
warpctl switches open <env> <switch>... --why=<why> [--percent=<percent>]
warpctl switches status <env>
```

- `close` and `open` show what they change, ask for the env's name and write the switches to the `deployment-blocks` table, under the key `<env>-live-switches`. Whoever may write that table may already choose the version of every service.
- On each host the run workers read that key every 10 s between them and keep it as `$WARP_HOME/switches/switches.yml`, which every block that mounts config sees read-only at `/srv/warp/switches`. The server lays it over its config version's `sidecar.yml` every 20 s. So a switch is everywhere within a minute, nothing restarts, and no host waits for another.
- **A switch that was sent stands until it is sent again**, over every later config version, restart and release. Write the same state into the config repo afterwards; `status` names each switch that differs from it, and each block that does not go by the last send.
- `switches/switches.go` lists the switches and what closing each one means. Any other name is refused. Checks, steps that can't be taken back, and what a service reads only at its start are not among them. `format2.deletes` and `downgrade_grace` stop deletions: opening one goes back to what `sidecar.yml` says and never turns a deletion on by itself.
- When the table can't be read, or the file is broken, each host and each block keeps the last good one. A block that starts and finds only a broken file opens none of these switches. A host that has never had the file, because it started for the first time while the table couldn't be read, goes by its config version until the table answers.
- The first send of an env needs `--first`. Without it the command refuses to write to a table that holds nothing, since the table may have lost what was sent.


## What is vault?

This is where you put sensistive files that should never be in a docker repo. These are usually stored in some encrypoted way and set up on the target host in some secure way.

A service with the vault mounted (`mount: vault: yes`, the default) sees the whole vault home. Files that only some services may read go in the host's scoped vault home instead, `$WARP_HOME/vault-scoped` (`WARP_SCOPED_VAULT_HOME`, or `scopedVaultHome` in `warp.json`), which no unit mounts whole. A service gets one of them by listing it in its `secret_files`; each listed file is mounted read-only at `/srv/warp/secrets/<file>`, taken from `<scoped>/<env>/<file>`, `<scoped>/<file>`, `<vault>/<env>/<file>` or `<vault>/<file>`, the first that exists. A symlink at any of them is refused.


## TLS certificates

`warpctl lb create-config` runs when the lb image is built, and the image keeps its output, so a path in the nginx config is fixed until the next lb image. For each host name it tries the exact name, then the wildcard, then the top name, and takes the first with a certificate and key:

1. `tls/current/<name>/<name>.pem` and `.key`, if the vault holds them
2. `tls/<version>/<name>/<name>.pem` and `.key` in the newest version that holds them

A vault with no `tls/current` gets the versioned paths, as it always has. An entry in `tls/current` that cannot supply its pair stops the build: read as absent, it would bake a versioned path into the image, and a swap would miss that name.

**Production stays on versioned paths.** The owner decided on 2026-11-06 (QD-022) that, for now, no vault entry and no lb image reads `tls/current`. Every lb reads each name from its newest version, and a new certificate reaches an lb with a new lb image, as before. Do not commit `tls/current` to the vault.

Paths under `tls/current` name no version, so an lb that read them could change certificate with no new image: move the link, then reload nginx. `sidecarctl certs swap <env> <version>` does that on one lb host. It lives in the server repository with every operations command the sidecar build adds (QD-750), and `server/sidecarctl/cmd_certs_swap.go` says what it checks before it moves anything and how it puts the links back when nginx refuses. It is built and unused: on an lb host today it finds each lb reading the version's names from versioned paths, refuses, and changes nothing.

Two hazards stand in the way of committing `tls/current` to the vault, beyond that decision:

- **An lb image reading an entry needs it on every host.** The image reads `tls/current` for each name the builder's vault held there, and nginx does not start without the entry. The failed candidate is stopped and the old lb keeps serving, but no lb on that host can deploy until the entry is there.
- **The vault copy to the hosts writes through links.** `playbook-edges.yml`'s copy follows a link it finds in the destination, so when a vault link and a host link differ it leaves the host link in place and overwrites the files of the version that link points at. A version's key is also a jwt key (`server/session/by_jwt_keyring.go`), so that destroys a key that tokens still verify against. The same copy silently drops a new link in a `tls/current` a host already has. Links that only the hosts hold are safe from it.


## Local routing

The `local_routing_on` target of the warp makefile edits `/etc/hosts` to direct the service hostnames of the `local` env to this host. The hostname of your dev computer is also used as an alias so that you can create DNS entries for your dev computer for second-device/mobile testing.

```
make local_routing_on
make local_routing_off
```


## Set up a deployment environment

You create a deployment environment where you want services to run. Each environment needs a host and a network interface. Each network interface runs its own lb. For example if you have three interfaces, you can have three public IPs and run three lbs. The lb is meant to receive traffic directly from the internet without a NAT so that the source IPs are preserved. Each public IP would typically be exposed in the service DNS records.

A `transparent: true` interface is the exception: no lb runs on it, and the services pinned to its host bind its addresses directly. It is not an lb block, so `warpctl deploy <env> lb`, `ls versions`, `lb blocks` and `lb create-config` leave it out. It still gets its routing table, docker network, DNS names and router config. Its unit `warp-<env>-lb-<interface>` (`warpctl service run <env> lb <host>-<interface> --transparent=true`) deploys nothing; it only reconciles the interface's policy routing and masquerade, which the services behind the interface use.

Create systemd units for all your services, organized by host.

```
warpctl service create-units <env> --out=<outdir> --target_warp_home=/srv/warp --target_warpctl=/usr/local/bin/warpctl
```

On the target server host, create the target WARP_HOME.

```
/srv/warp
  config
  vault
  site
```

Create the docker networks and init the routing tables.

```
# execute the commands printed here
warpctl service docker-networks <env>
# append the config printed here to the bottom of /etc/iproute2/rt_tables
warpctl service routing-tables <env>
```

Also make sure the log dir exists and that docker is logged in.

```
mkdir /var/log/warp
sudo docker login
```

Configure vault and site outside of warp (e.g. Ansible or some secure system image tool). We will deploy the config as the final step.

Copy `warpctl` to the host into `/usr/local/bin`.

```
export WARP_HOME=/srv/warp
warpctl init --docker_namespace=<docker_namespace> --dockerhub_username=<dockerhub_username> --dockerhub_token=<dockerhub_token>
```

Now copy the systemd units for the host into place (e.g. `/etc/system/system.d/`) and enable all the units.

```
for s in `find /etc/systemd/system -iname 'warp-*.service' | xargs -n 1 basename`; do
    sudo systemctl enable $s;
    sudo systemctl restart $s;
done
```


## Build and deploy

```
warpctl stage version local
warpctl build <env> <service>/Makefile
warpctl deploy <env> <service> latest-local --percent=50
```


## Build

Each service needs a Makefile that builds its release binaries and publishes a Docker image. Before using `warpctl build`, install the Go vulnerability scanner:

```
go install golang.org/x/vuln/cmd/govulncheck@latest
```

`warpctl build <env> <Makefile>` runs the Makefile's `all` target, runs `govulncheck -mode=binary` against every Go executable under `build/linux/{amd64,arm64}`, and only then runs `warp_build_image`. A missing scanner, missing release binary, scan error, or reported vulnerability stops the build before the image target can publish anything.

Service Makefiles must keep compilation in `all` and image publication in `warp_build_image`. The legacy `warp_build` target is reserved as a fail-closed guard against bypassing the scan. `warpctl build` exposes these env vars to both targets and to the scanner:

- WARP_ENV
- WARP_SERVICE
- WARP_VERSION
- WARP_DOCKER_NAMESPACE


## Validation

To allow validation during deployment, the service needs to listen on http port 80 to the `/status` route, and response with a status object:

```
{
	"version": ""
	"configVersion": ""
	"status": ""
}
```


## Adding a service

`server/cli/mcp` is the service to copy. Each step lands with the service, in the repo that owns it, and the block in `services.yml` comes last:

1. **Makefile**, in `server/cli/<svc>/`. `all` builds the binaries into `build/linux/{arm64,amd64}`, `warp_build_image` publishes, and `warp_build` stays a failing guard (see [Build](#build)). `warpctl build` takes the service and image name from this directory, so one directory is one service, and two roles of one binary need a directory each.
2. **Dockerfile**, beside it. A block with `{vault: no}` leaves out mcp's `.aws` link.
3. **Lock entry.** Name the service and its package set in `services` of `server/cli/runtime-packages.lock.json`, and in `wantServices` of `server/local/runtimepackages/runtime_packages_test.go`, which fails on a Dockerfile it has not reviewed. `server/cli/RUNTIME-PACKAGES.md` explains the lock.
4. **Source graph.** Add `./cli/<svc>` to the build in `server/local/source-graph/service_compile_test.go`.
5. **Build lines.** Copy mcp's block in `build/all/run.sh`, from `release_build image-mcp` to its `builder_message`. `build/all/test_release_recovery.py` pins the set of these blocks.
6. **Rollout class.** Add a branch to the `case` in `build/all/deploy-rollout.zsh`, where an unclassified service exits 64. `TestRolloutClassesSidecarServices` in `build/all/deploy_rollout_test.go` holds the classes the sidecar services already have, and `TestEveryImageRunShBuildsHasARolloutClass` fails on an image `run.sh` builds with no class.
7. **Block**, in `services.yml`. A sidecar service's block is a fragment in `services/sidecar-blocks/`, checked against a synthetic base by `services/sidecar_blocks_test.go`, which the owner merges into the vault's file with `sidecarctl services apply-fragment` (`services/sidecar-blocks/README.md`): as one new version on top, checked by the loader, with every earlier port where it was. Only now does the service join `staged_services` or `single_pass_services` in `deploy-rollout.zsh`, and `SERVICES` in `build/all/release-preflight.py`. A rollout runs `warpctl deploy` for each service listed, and `warpctl deploy` panics on a service with no blocks, which stops the rollout. Two tests pin those lists and change with them. `TestRolloutUsesOnlyOlderOnlyForSampleableServicesAcrossEveryWave` in `build/all/deploy_rollout_test.go` holds each class's list. `build/all/test_release_preflight.py` holds `SERVICES` and, in `test_all_services_exact_guards_two_workers_after_native`, the services that deploy `--only-older`, which a staged service joins.

The staged class deploys with `--only-older`, which warpctl refuses unless it can read each block's running version through the lb: the service has a standard status on port 80, is not `lb_exposed: false`, and has at least one host behind a non-transparent lb interface. `exposed: false` alone keeps the status route. A service on transparent interfaces only has no route, and has to deploy in a single pass.

A block runs on every host its service is on, so a deploy of one block reaches all of those hosts at once. To deploy host by host, give each host a service of its own, each pinned by `hosts`.


## MacOS local developer setup

Hostname matters for local versions. Make sure you have a unique one for your team.

```
sudo scutil --set HostName <YOURHOSTNAME>
sudo scutil --set LocalHostName <YOURHOSTNAME>
sudo scutil --set ComputerName <YOURHOSTNAME>
```


## Router setup guides

Do not connect the LB interfaces directly to the WAN without setting a firewall policy to expose only the LB external ports. It's best to use a high packet-per-second router in front of the LB interfaces to apply traffic shaping, standard firewall rules, and only expose the LB external ports.

- [EdgeRouter basic setup guide](router-setup/edgerouter.md)

### Generated EdgeOS router configuration

The design of the generated configuration, class by class and in the
detail a reviewer needs, is `warpctl/VYOS.md`. In short: `warpctl vyos`
renders the complete `config.boot` of each EdgeOS router in
front of the LB interfaces from `services.yml`, so the router firewall opens
exactly what warp publishes on each interface and nothing else:

```
warpctl vyos hosts <env>                                  # <router> <management ipv4> <class> per line
warpctl vyos list-gateway-routes <env> [<router>]         # what the upstream gateway must route to the routers
warpctl vyos update-settings <env> [<router>] --in=<indir> # merge the live lan routers' hosts into config/<env>/settings.yml
warpctl vyos create-config <env> [<router>] [--out=<outdir>]
warpctl vyos create-migration <env> [<router>] --in=<indir> [--desired=<desired_dir>] [--out=<outdir>] [--commit-confirm=<minutes>]
warpctl vyos compare-config <router> --desired=<desired_dir> --in=<indir>
```

`create-config` writes `<outdir>/<router>-config.boot`. `create-migration`
reads each router's live configuration (`show configuration`, or `show` in
configure mode) from `<indir>/<router>-live.config` and writes
`<outdir>/<router>-migration.sh`, a vbash configure session of `delete` and
`set` commands that turns the live configuration into the generated one and
commits it. With `--desired`, the explicit router's already-rendered
`<router>-config.boot` is the target and protection authority; services and
settings are not reloaded. A rejected set/delete stops before commit, but
commit or cleanup failure does not prove the running router is unchanged.
The script refuses to delete under, or delete an ancestor of, the WAN interface, the management vpn, ssh, the
login users or the default gateway, since any of those could cut the
management path to a remote router. A live secret that `show` masks as
`****************` is counted as unverified, not assumed equal or rotated.
Identifiable live and desired WAN local-firewall attachments are both
protected; an unidentified live uplink is explicitly qualified. Same-family
address replacement remains supported, without claiming reachability proof.

`compare-config` is read-only and emits one private versioned JSON document.
It reads the one rendered `<router>-config.boot` plus optional
`<router>-live.config` and `<router>-saved.config` captures; it never reloads
settings or contacts a router. Running/saved comparison counts, protected
drift, concealed values, derived neighbor expectations and explicit conntrack
fields have separate authority. Missing captures stay unknown; an empty input
directory supports desired-topology-only use. This proves neither snapshot
atomicity nor live neighbor health. See VYOS.md section 9.3 for the schema.

`services.yml` describes the site's gateways in a top level `gateways`
section and its routers in `routers`. A gateway (`<site>-<n>-gateway-<k>`)
is one upstream's blocks: `ipv4` and `ipv4_gateway`, `ipv6` (the /48) and
`ipv6_gateway` (on its first /64). A gateway the ISP manages is tracked for
its blocks only; a gateway of ours is also a router of `class: gateway`
with the same name, or the `class: gateway_edge` router that names it
(below). A router has a `class`: `edge` (the default) fronts LB
interfaces, `lan` is the site's regional lan, `gateway` is an upstream of
ours, and `gateway_edge` is both an upstream of ours and the edge router
of the hosts on its blocks. An edge, lan or gateway edge router names its
`gateway` and derives its WAN block, the site's /48 and both gateway
addresses from it; only its own `wan_ipv4` on that block is declared. Every router is attached to UISP
(`unms` is required; `pending` renders the empty stanza of a router that is
not in UISP yet). A router with `planned: true` is rendered but not rolled
out: `warpctl vyos hosts` leaves it out and its vpn address may wait. An
edge router attaches each LB interface to a router port with `router` and
`router_interface`. A router named `<site>-<n>-<m>`, `n` a digit and `m` a
hex digit (the tenth router of site 5 is `<site>-5-a`), derives everything
else from its id `nm`, which the IPv6 hextets take as hex; an id with a
letter derives no management /24, so that router declares `lan_ipv4`. Its
WAN IPv6 address is `<prefix>::nm/64` (the
gateway's /64, never the whole /48, which would put every site address
on-link on the WAN port and cut the router off from the blocks the upstream
routes to the other routers), port `ethP` advertises `<prefix>:nmP0::/64`
inside the router's `<prefix>:nm00::/56` (which the upstream must route to
the router's WAN address: `list-gateway-routes` prints the request, one
IPv6 route per router, the note that IPv4 needs none since the block is
on-link and the routers proxy-arp for their hosts, and the pre-convention
`/64` routes to retire), and the management bridge is `192.168.nm.0/24`.
The router blackholes the rest of its /56 and the pre-convention
`<prefix>:nm::/64` of its id, so an unrouted address is dropped on the
router instead of looping back to the upstream. An attached interface holds
its public IPv4 address itself (the host's netplan sets it, with the
block's gateway as its default route) and gets its IPv6 address by SLAAC
from the port; the router proxy-arps for the host on both sides and routes
the /32 to the port. Per attached interface the router opens what is served
there. On a plain LB interface: the LB http ports on tcp, each LB stream
port on the protocol of the service it maps to when that service runs on
the host (forward targets and ports kept private for a draining LB
generation stay closed), and the LB forward ports whose target is served on
the host (warp's host-side dnat rewrites them to the LB's listener there on
both address families, so the router only admits the public port). On a
transparent
interface no LB front runs, so only the host-pinned services' own ports
open: their `external_udp_ports` and `external_tcp_ports`, one `tcp_udp`
rule for a port a service owns on both, and the allocated external port of
every service port listed in `public_ports`. The allocated port behind a
public udp or tcp port never opens. Firewall rule descriptions name the
host, interface and owner, e.g. `warp fern ens1np0 proxy g1 socks`.

A host-pinned service's `external_udp_forward_ports` alias a public udp port
to one of its `external_udp_ports` on the block's own interface dnat, the
same mechanism as the LB's `udp_forward_ports`, on both address families
(the alt service: `53: 4053`, so whodis answers on the dns port). The router
in front only admits the public port. Destination nat on a router itself is
declared in `services.yml`, never inferred: an LB interface declares
`router_tcp_forward_ports` and `router_udp_forward_ports` for custom
rewrites to that host, and the router also opens the target port; EdgeOS
nat is IPv4-only, so these are. A rewrite of a port that is served on the
interface, or two rewrites of one public port, is refused.

A lan router (`class: lan`) bridges every port but the WAN into the
regional lan `192.168.nm.0/24`, or carries the lan on one port behind a
hardware switch when `lan_port` names it (no bridge, the same addresses and
adverts), advertises `<prefix>:nm00::/64` on it with itself as the resolver
on both families, and pins the hosts by
dhcp to the `lan_hosts` block of `config/<env>/settings.yml` (host name to
`ip` and `mac`; every `routes` address of the per host settings that lies
in the lan must agree with it). `run-routers.sh --update-settings` seeds
and extends that block from the live routers: `warpctl vyos
update-settings <env> [<router>] --in=<indir>` reads each lan router's
capture, adds the static mappings the block lacks, reports a host whose
live address or mac differs and leaves it alone, never removes one, and
rewrites only the block so the anchors and comments of the file survive.
The lan is masqueraded without exclusion and admits nothing from the WAN
block on its own; the router's `public_ports` (`8022: {host: <lan host>,
port: 22, description: backup ssh}`) are the forwards it does open, each
an accept rule and a destination nat to the host's lan address. Nothing
is attached to a lan router. `warpctl vyos hosts` prints the class as its
third column.

A gateway router (`class: gateway`) is the site's upstream that we manage,
on the `isp_interface`. The two families arrive differently. The ISP keeps
the IPv4 block of the gateway's `gateways` entry on-link at its own
`ipv4_gateway` address, so the gateway holds `wan_ipv4` (an address of the
block, the next after the ISP's) on the ISP link and carries the routers
behind it exactly as an edge router carries its hosts: each router's
address and every host attached behind it are `/32` interface routes to
`br0`, the bridge over the `block_interfaces` the routers plug into, and
the gateway proxy-arps for them on the ISP link and for the ISP's gateway
on the bridge. The routers behind it keep the ISP's address as their
default gateway and need nothing routed upstream. The /48 arrives over a
point to point tunnel, `isp_ipv6` (a /126, the ISP at ::1 and the gateway
at ::2): the site's `ipv6_gateway` (`::1` of the first /64) sits on `br0`,
the gateway routes each router's `<prefix>:nm00::/56` to that router's WAN
address and blackholes the rest of the /48, so an unrouted address is
dropped there instead of looping back to the ISP. The gateway forwards
everything else unfiltered (the routers behind it filter) but drops bogon
sources on the ISP link, the site's own blocks among them (only icmp from
the ISP's gateway address, which lies inside the IPv4 block, is let
through ahead of that drop); its own `local` chain is hardened like every
router's. There is no nat. `bridge_interfaces`
with `lan_ipv4` give it a management bridge (`br1`) on the reserved port,
with dhcp and the resolver; a gateway has no router id, so by convention
gateway `k` of a site uses `192.168.(200+k).0/24` (gateway-3 is
192.168.203.0/24), which keeps clear of the routers' 192.168.nm.0/24. By convention the fiber lands on eth1 (the first
SFP+ port), eth2 is the management port, and eth3 to eth8 carry the routers
behind it. `list-gateway-routes` prints, per gateway, the routes an ISP
gateway must be asked for and the routes a gateway of ours renders itself.

A gateway edge router (`class: gateway_edge`) is a gateway of ours and an
edge router in one box, for a site whose hosts plug into the router on the
ISP link itself, with no router behind it. It names its `gateway`, takes
the ISP link as its `wan_interface` with `wan_ipv4` on the block and the
point to point `isp_ipv6` as a gateway does, and carries its hosts on
`lan_interfaces` exactly as an edge router does: each port advertises its
`<prefix>:nmP0::/64`, each attached interface's address is a `/32` to its
port, and the router proxy-arps for them on the ISP link and for the ISP's
gateway on the ports. The IPv6 default route goes up the tunnel and the
router blackholes the rest of the /48. Its WAN chains drop the bogons and
the site's own blocks first, as a gateway's do (the ISP gateway's icmp
excepted), then admit what is served on each attached interface, as an
edge router's do, without the edge router's rule that trusts the site's
blocks: nothing of them arrives from the ISP. Its management bridge is an
edge router's, masqueraded. Validation keeps it the only router on its
gateway and refuses a gateway that a `class: gateway` router already
serves; `list-gateway-routes` has nothing to request for it.

Every router gets the same hardening: the WAN chains drop by default and
log a rate-limited sample of the drops (rule 9000, `limit 5/second`) instead
of logging every drop, echo requests to the router itself are admitted at
`10/second` and dropped above that while every other icmp type passes
unthrottled (path mtu discovery, neighbour discovery), forwarded icmp is
never limited, the router sends no redirects, ssh takes keys only (every
router must carry an admin login with a public key, which `services.yml`
validation enforces), the gui refuses the older tls ciphers, nothing is
reported to the vendor, and the conntrack helpers are off. Per router,
`services.yml` sets what differs between the boxes: `conntrack_table_size`
and `conntrack_hash_size` (an EdgeRouter Infinity runs 1048576/131072, a
1 GB EdgeRouter 4 keeps the platform defaults by leaving them unset),
`offload_ipv4_forwarding` (default on) and `offload_ipv6_forwarding`
(default off; needs IPv4 offload, and is a measured toggle since offloaded
packets bypass the firewall counters), and `masquerade_wan_block` (default
false: the hosts' public addresses are excluded from the egress masquerade
and only the management bridge is translated).

`xops/main/ansible/run-routers.sh` builds warpctl, backs up each router's
`/config/config.boot` to `/config/bak/`, applies the migration, verifies the
running configuration converged to the same rendered bytes, and only then
uploads and byte-verifies a private boot staging file before an atomic
same-filesystem rename. A failed/partial upload leaves the previous default
unchanged. Unknown masked comparisons refuse automatic apply/save before
mutation; `--check` still exposes that boundary. The migration runs detached from the ssh session and reports
its exit status through a file the script polls, reconnecting as needed,
because a commit that replaces the router's WAN address (the migration
guard allows replacing an address in the same commit, never removing one)
drops the management vpn for a minute or two. The status deadline includes
SSH time, each local SSH has a 30-second limit, and zero polling intervals
are rejected. Timeout/nonzero/ambiguous commit outcomes retain private
diagnostics and require inspection before retrying. Local SSH cancellation
does not cancel a detached remote commit. EdgeOS v3.0.1 has no
`commit-confirm`, so the saved configuration is the fallback: a reboot
restores it until the new one is installed. `--commit-confirm=<minutes>`
exists for a VyOS router; the script never initiates recovery reboots. The first run against a router that does not
carry the fleet key yet prompts for the password; the commit installs the
key and turns password authentication off in the same step.

### Generated DNS records

`warpctl dns` derives the public records of every domain in `domains` from
`services.yml` and reconciles the registrar with them (`route53` or
`cloudflare`, from the `domains` map):

```
warpctl dns plan <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--cloudflare-token-file=<path>]
warpctl dns sync <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--cloudflare-token-file=<path>]
```

`--host=<host>` limits a plan or sync to that host's records in the route53
zones: its `<host>-<iface>` records, its members of the lb sets and their
health checks. It deletes nothing and skips the cloudflare zones, whose round
robin sets name no members. A note in each zone counts the changes it held
back. It publishes a new edge while the zone's other pending changes wait for
review.

Before a `sync` changes anything, even a health check, it plans every domain.
When the plan writes an lb address that its zone holds in no A or AAAA record
yet (a new edge or interface), a preflight first checks every lb host (each
host with an `lb.interfaces` entry) and refuses the sync unless each one holds
a `/srv/warp/<env>/vault/services.yml` whose head version lists the address
among its lb interfaces. The hosts' services read their own copy, not the
controller's: the taskworker's dns watch takes its lb addresses as the answers
it expects, and connect places clients on the edges it lists. So deliver the
vault's `services.yml` to every edge first, then sync. The preflight reads only
each host's checksum, owner and mode, with an ansible `stat` through
`<WARP_HOME>/xops/<env>/ansible/inventory.yml`, never the file. It matches the
checksum to the controller's `services.yml` or to a revision of the vault's
history (`git cat-file --filters`), whose lb interfaces it reads locally. A
host it cannot read, one with no file, and one whose file is no vault revision
refuse too. The refusal names the hosts and prints the single-file delivery
command for them (`--check` first). A run that publishes no new address, such
as a weight change or a removal, reads no host. `plan` prints the same
verdict without failing.

`plan` prints every derived name and the changes each registrar would make;
`sync` applies them. The primary domain `P` (`domain`) carries the whole
pattern: `<env>-lb.P`, the interfaces that run an LB front (not the
transparent ones), as a weighted record set with a health check per member
and address family on route53 (`http://<address>:80/<lb hidden
prefix>/status`, host `<env>-lb.P`; the member weight is the interface's
`dns_weight`, 100 by default) and as round robin on cloudflare, plus
`<env>-lb-v4.P` and `<env>-lb-v6.P` for one family each; `<env>-<service>.P`
for every exposed service and the service's `expose_aliases` and
`expose_domains` under `P`, as aliases of `<env>-lb.P` (a name whose first
label ends in `-v4` or `-v6` carries that family only, so a service lists
its own `api-v4`-style names); `<host>-<iface>.P` for every LB interface
(A, and AAAA when it has an IPv6 address); for a host-pinned service with
no LB in front (alt), `<env>-<service>.P` with `-v4` and `-v6` names and
its `dns_aliases`, resolving straight to the interface addresses of its
hosts; the `dns_aliases` of the lb_alt service (connect, once it fronts the
LB interfaces itself; the `alt.*` names), resolving to the LB interfaces
lb_alt is in effect on: an alias of `<env>-lb.P` when every member of the lb
set is lb_alt, otherwise a weighted record set over the lb_alt members that
reuses their `dns_weight` and health checks, and nothing, with a note,
while no member is lb_alt, with each `-v4` or `-v6` name aliasing the name
it narrows in one family; and a top level expose alias `<host>.P` of an LB
host carrying the host's addresses, with `*.<host>.P` aliasing it. An
lb_alt interface stays a member of `<env>-lb.P` like any other front, with
its weight and health check, and connect's front answers the check's status
route on port 80. A `dns_aliases` name is dns-only, with no certificate or
server name, and has one owner: no two services list it, no service also
serves it as an expose alias, expose domain or redirect alias, and the
derivation refuses a second producer of it. Every other domain `X`
carries only `<env>-lb.X` and, aliased to it, the aliases under `X` of the
services the `dns` block lists in `other_domain_services` (the web service).
On cloudflare an alias is a CNAME, a single family alias carries the
addresses since a CNAME cannot, and the sync never flips whether a name is
proxied: an existing proxied name stays proxied (with the automatic ttl), a
new name starts unproxied. A name the `dns` block lists in `unproxied` must
never be proxied, since a proxy terminates its TLS: while cloudflare proxies
one, `plan` and `sync` refuse that domain before any change, whether or not
the version derives the name, so a person turns the proxy off (QD-012's key
origin). The names in `cloudflareNeverProxiedNames`
(`warpctl/dns_cloudflare.go`: `sidecar.ur.io`), which are served only from
the LB fronts, need no listing, and the sync corrects them itself: their
records are always unproxied, an alias of one carries its target's addresses rather
than a CNAME, whose answer would be the target's, proxied or not, and a
proxied record found at one is set unproxied, with a note, even when the
derivation does not produce the name or lists it as `unmanaged`. One that is
also listed in `unproxied` is refused like any other. The `dns` block also sets the record `ttl` (60)
and lists `unmanaged` names the sync never touches even though they are
derived, such as an apex that fronts a CDN. Its `records` declare names the
version cannot derive (§19.5's W11): each a `name` under a registrar domain,
holding A and AAAA from the lb `interfaces` it lists (each a `host` and its
`interface`, so the addresses stay derived), and the `mx` and `txt` values it
writes out, e.g. a report host's MX and its DMARC authorization:

```yaml
dns:
    records:
        -   name: rpt.example.com
            interfaces:
                -   host: edge-3.example.com
                    interface: ens1np0
            mx:
                - 10 rpt.example.com
        -   name: "*._report._dmarc.rpt.example.com"
            txt:
                - v=DMARC1
```

The sync owns a declared name's MX and TXT only where its record declares
them, so a name's other mail and verification records stay as they are. A TXT
value is one quoted string, as route53 holds it, and a rerun reads route53's
quoted values and `\052` wildcards back to what it wrote and plans nothing.
Only route53 publishes them: a record on a cloudflare domain refuses the plan.
Names at domains outside
`domains`, expose aliases of hosts that have no LB interface, and everything
not derived are reported and left alone. On route53, a record of the
primary domain at a name the derivation no longer produces, in an env's
namespace (`<env>-...`) or at a service's `dns_aliases` name, is reported by
`plan` and `sync` as a `stale ...` note for explicit removal and never
deleted, such as the `<env>-alt` records once the alt service is removed;
listing the name in `unmanaged` silences the note. Route53 health checks
with the LB status path and host that no member references any more are
removed. The
route53 credentials come from the standard AWS environment or `~/.aws`; the
cloudflare token from `CLOUDFLARE_API_TOKEN`, `--cloudflare-token-file`, or
`<WARP_HOME>/root/servers/cloudflare`, and it needs the zones' DNS edit
permission.



![Warp Control](res/images/warpr.webp "Warp Control")
