# Image digests

Every service image a host runs is pinned to the content digest its release
recorded. A deploy writes the digest into each block's deployment record, and
the host pulls and runs `<repository>@sha256:<digest>`, never a tag. An image
whose content differs from the pin does not run.

## Why

A tag is a name that the registry resolves when a host pulls. With a pin, a
host runs the content the build published, whatever the registry, or the
connection to it, serves later. Docker checks a pull by digest against the
digest itself, so the check does not depend on the registry's certificate or
on any public-key algorithm. A SHA-256 digest keeps a large security margin
against quantum computers.

## The path

1. **Build.** `warpctl build` pushes `<namespace>/<env>-<service>:<version>`.
   The image's digest is the SHA-256 of its image index.
   - A release records the index the registry served right after the push, as
     the build repo's image receipt (`all/release-checkpoints.zsh`). The
     digest is the receipt's SHA-256, and the rollout posts every digest in
     its first message.
   - For a hand build, the digest is the `Digest:` line of
     `docker buildx imagetools inspect <namespace>/<env>-<service>:<version>`,
     read right after the build.
2. **Deploy.** `warpctl deploy <env> <service> <version> ... --image-digest=sha256:<digest>`.
   - The digest is required. Without it, or with one that is not 64
     lowercase hex digits, the deploy changes nothing.
   - The deploy reads the index that the registry serves for the version tag.
     If that index hashes to any other digest, the deploy refuses and changes
     nothing.
   - Each block's record gets `version` and `image-digest` in one write. The
     `<block>-latest` and `latest` tags are set from the pinned content.
   - `--preflight --allow-missing-image` runs before the image exists, so it
     takes no digest.
3. **Host.** The run worker reads the version and the digest from the same
   record.
   - A record without a valid digest is refused, and the refusal is logged.
     Nothing is pulled and no container starts. A running container keeps
     serving, and a stopped block stays down until a deploy pins its image.
   - The worker pulls `<repository>@<digest>`. The image store must hold the
     pulled image under that digest. The worker runs it by image id, with the
     label `warp.pinned_image=<repository>@<digest>`.
   - Just before the container starts, the worker reads the record again. If
     the version or the digest has changed, the worker does not start that
     container and returns to its normal poll.
   - The same version pinned to a different digest counts as a new target:
     the block deploys it.

## Coverage

Every unit that runs `warpctl service run` is covered: the lb, the
config-updater and every service block. It does not cover images that run
outside warpctl, the base images that builds start from, or images that tools
run, such as the one `certs issue` uses.

Pinning removes the registry, and the connection to it, from the set of things
that can choose what runs. Whoever can write deployment records can still
choose, as before.

## Operating

- `warpctl ls versions <env> [<service>] --digests` lists each block's
  version and digest, and marks the records that hosts refuse.
- **Rollback:** deploy the earlier version with its own digest. Take the
  digest from that release's digest message, or from `ls versions --digests`
  before the roll.
- **Undo:** revert this change. There is no setting that turns the check off.

## Turning it on

Hosts refuse records without a digest, so every record needs one before the
hosts run this warpctl. In order:

1. Every machine that deploys gets this warpctl, together with the build
   repo's rollout that passes the digests. From then on, every deploy pins.
2. Re-pin any record still without a digest: deploy the version it already
   names, with that version's digest. A worker that runs an older warpctl
   restarts only when the version changes, so this restarts nothing.
3. Check that `ls versions <env> --digests` marks no record as refused.
4. Install this warpctl on the hosts. Each block deploys its pinned image when
   its unit restarts.
