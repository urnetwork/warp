# Image digests

Every service image a host runs is pinned to the content digest its release
recorded, and the pin is signed. A deploy writes the digest and the pin's
signatures into each block's deployment record. The host checks the
signature, then pulls and runs `<repository>@sha256:<digest>`, never a tag. An
image whose content differs from the pin does not run, and neither does a pin
that no key built into warpctl signed.

## Why

A tag is a name that the registry resolves when a host pulls. With a pin, a
host runs the content the build published, whatever the registry, or the
connection to it, serves later. Docker checks a pull by digest against the
digest itself, so the check does not depend on the registry's certificate or
on any public-key algorithm. A SHA-256 digest keeps a large security margin
against quantum computers.

## Signed pins

A pin is the line

```
urnetwork-image-pin 1 <env> <service> <version> <digest>
```

`warpctl image-pin <env> <service> <version> <digest>` prints it, ending in
a newline, which the signature covers too. The signature is ML-DSA-87, by a
key built into warpctl (`image_pin.go`). Each key signs under its purpose's
label (the FIPS 204 context), so it cannot sign for another purpose. The
signatures come in a signature file, the format of a release's
`SHA256SUMS.sigs`:

```
urnetwork-signatures 1
ml-dsa-87 <key id> <signature, base64>
```

- **Built-in keys.**
  - The build machine's key, id `f16e7e1d7bd53451`, label
    `urnetwork-build-1`, signs every pin a release deploys. It is the key that
    signs the release's `BUILDER-SHA256SUMS`; that list starts with another
    first line, so neither can stand for the other.
  - The deploy key, id `991905aed2de1432`, label `urnetwork-deploy-1`,
    signs the pins of hand deploys. It is a key file in the private release repo,
    `deploy/ml-dsa-87-deploy.key`, locked by git-crypt only, so anyone who
    can unlock the release repo can sign a hand deploy. Its label lets it sign
    neither an update nor a builder list. factury `release/deploy-key.sh`
    makes it.
- **Hand deploys.** Sign the pin with the deploy key file, then deploy:

  ```
  warpctl image-pin <env> <service> <version> <digest> --sign-key=<release repo>/deploy/ml-dsa-87-deploy.key > <service>.pin.sigs
  warpctl deploy <env> <service> <version> ... --image-digest=<digest> --image-signatures=<service>.pin.sigs
  ```

  `warpctl image-pin --sign-key` reads the key into memory only. It signs
  only with the built-in deploy key, checks its own signature, and prints the
  signature file, which holds nothing secret. One signature file serves every
  wave of the same version.
- **Checks.** A signature file must be strict: the header, one line per
  signature, a newline at the end, no key twice, at most 64 KiB. Lines of
  other kinds and from unknown keys are skipped. A built-in key's signature
  that does not verify refuses the pin, even beside a good one.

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
   - The release signs each image's pin with the build machine's key and
     keeps the signature file beside the receipt.
2. **Deploy.** `warpctl deploy <env> <service> <version> ... --image-digest=sha256:<digest> --image-signatures=<file>`.
   - The digest is required. Without it, or with one that is not 64
     lowercase hex digits, the deploy changes nothing.
   - The signature file is required too. The deploy checks it before it
     reads the registry; a pin no built-in key signed changes nothing.
   - The deploy reads the index that the registry serves for the version tag.
     If that index hashes to any other digest, the deploy refuses and changes
     nothing.
   - Each block's record gets `version`, `image-digest` and
     `image-signatures` in one write. The `<block>-latest` and `latest` tags
     are set from the pinned content.
   - `--preflight --allow-missing-image` runs before the image exists, so it
     takes no digest and no signature file.
3. **Host.** The run worker reads the version and the digest from the same
   record.
   - A record without a valid digest, or whose pin no built-in key signed for
     this block's env and service, is refused, and the refusal is logged.
     Nothing is pulled and no container starts. A running container keeps
     serving, and a stopped block stays down until a deploy pins and signs its
     image.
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
that can choose what runs. Signing removes the deployment records too: what
runs is what a built-in key signed. Whoever holds a built-in key can still
choose.

## Operating

- `warpctl ls versions <env> [<service>] --digests` lists each block's
  version, digest and signing key, and marks the records that hosts refuse.
- **Rollback:** deploy the earlier version with its own digest and a pin
  signed for it. Take the digest from that release's digest message, or from
  `ls versions --digests` before the roll.
- **Undo:** revert this change. There is no setting that turns the check off.

## Turning it on

Hosts refuse records without a digest, so every record needs one before the
hosts run this warpctl. In order:

1. Every machine that deploys gets this warpctl, together with the build
   repo's rollout that passes the digests. From then on, every deploy pins.
2. Re-pin any record still without a signed digest: deploy the version it
   already names, with that version's digest and a signed pin. A worker that
   runs an older warpctl restarts only when the version changes, so this
   restarts nothing.
3. Check that `ls versions <env> --digests` marks no record as refused.
4. Install this warpctl on the hosts. Each block deploys its pinned image when
   its unit restarts.
