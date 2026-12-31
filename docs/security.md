# Security model

The provider is secure-by-default. This page explains the trust model so you can
operate it safely and understand the blast radius of each secret.

## cluster_token is not key material

`cluster_token` is a low-trust **correlation value**. The provider never derives a
credential from it (no `SHA-256(cluster_token)` anywhere); kubeadm's own CSPRNG
generators produce all tokens and keys.

- Validated at ingest: rejected if empty or under 16 characters; a loud one-time
  warning below roughly 128 bits of estimated entropy.
- Never logged. A leaked `cluster_token` does not, by itself, grant cluster
  access. Still, keep it confidential.

## Join material: bootstrap token + CA pin

Worker and control-plane joins use a **bounded-TTL bootstrap token** (default 1h)
plus a **CA SPKI pin** (`caCertHashes`). CA pinning is **mandatory and enforced by
construction**: the provider refuses to emit a token-discovery join config without
a CA hash and never sets `unsafeSkipCAVerification`. For externally-managed control
planes you supply the anchor (a CA hash, `CACerts`, or a CA-embedded discovery
file); supplying both a hash and `CACerts` cross-validates them and fails loud on
mismatch.

A leaked **worker** token grants, within its TTL, the ability to join one node as
a `system:node` identity. Bounded and comparatively low-value.

## The control-plane certificate key is root-equivalent

A control-plane join additionally needs a `certificateKey` that decrypts the
cluster PKI - **including the CA private key** - uploaded to the `kubeadm-certs`
Secret. Anyone holding the cert key (plus a live token and API reachability) can
obtain the CA key and mint a credential for any identity. **Treat a control-plane
join bundle as a cluster root credential.**

Controls the provider enforces:

- The cert key is minted **fresh per control-plane join**, never reused or
  persisted by the provider.
- It flows only through a `0600` file on tmpfs (`/run`), consumed via kubeadm's
  `--config`, and shredded immediately after the kubeadm process returns. It never
  appears on a command line and is never logged (kubeadm stderr is sanitized at
  the error boundary; structs that carry it self-redact).
- The upstream **2h expiry** on the `kubeadm-certs` Secret is preserved (never
  stripped, never `TTL: 0`). A leaked cert key is worthless once the Secret
  self-deletes.

Operator responsibilities:

- Deliver control-plane material only over a **confidential, integrity-protected**
  channel, just before the node boots, fresh per node.
- Do not store, log, or commit a rendered control-plane cloud-config; do not leave
  it on the joined node's persistent storage after first boot.

## The trust boundary in v1

Under the operator-delivered model there is **no node attestation in v1**: the
provider cannot verify that the node receiving join material is the node you
intended. **The delivery channel is the trust boundary.** For control-plane
material the consequence of a compromised channel is full cluster takeover, not
one rogue worker. The pre-registered future hardening is **TPM2 node attestation**.

## Secrets at rest

The provider persists no bootstrap secrets of its own. A control-plane node still
holds full-cluster secrets at rest, all on the persistent partition:

| Artifact | Location | Notes |
|----------|----------|-------|
| kubeadm PKI, including the CA private keys | `/etc/kubernetes/pki` | `0600 root:root`. |
| kubeconfigs with embedded client keys | `/etc/kubernetes/*.conf` | `admin.conf` is cluster-admin. |
| Live etcd data (every Secret) | `/var/lib/etcd` | |
| kubeadm's etcd data-dir copies | `/etc/kubernetes/tmp/kubeadm-backup-etcd-*` | Written by `kubeadm upgrade` on every stacked control plane, regardless of encryption, and kept until you delete them or reset. |
| Provider pre-upgrade etcd snapshot | `/usr/local/provider-kubernetes/etcd-backup/` | Written only onto dm-crypt; kept until the next upgrade's snapshot; **not** removed by reset. |

All of these are plaintext on disk unless the persistent partition is encrypted.
For production, **kcrypt (TPM2) at-rest encryption of the persistent partition on
control-plane nodes is a documented requirement**. The provider never hard-fails on
missing encryption, and it does not yet emit a general runtime warning when it
cannot confirm encryption (tracked). The one place it checks is the pre-upgrade
etcd snapshot, which it refuses to write unless the snapshot directory is on
dm-crypt (see [Upgrades](./upgrades.md#etcd-backups)).

When you **decommission** a control plane, or **rotate credentials after an
incident**, delete the provider snapshot directory and any
`/etc/kubernetes/tmp/kubeadm-backup-etcd-*` copies (or wipe the disk): they keep
Secrets and keys that you have since deleted or rotated in the live cluster.

`/run` must be tmpfs (it is, on every supported Kairos image) - this is
load-bearing for control-plane joins, because the transient config there decrypts
the CA key.

## Cluster-config directory creation is not a security boundary (D-3 / F-UKIBOOT)

kairos-sdk's `clusterplugin` writes `/usr/local/cloud-config/cluster.kairos.yaml`
(cleartext `cluster_token` included) by opening it `O_CREATE|O_WRONLY|O_TRUNC,
0600` and never creates the parent directory. On a UKI (trusted-boot) node
that directory does not exist yet on the first boot after install, or on the
boot right after a state reset, so that write fails and the node never
bootstraps (see [Troubleshooting](./troubleshooting.md#first-boot-after-install-or-a-state-reset-never-bootstraps-d-3--f-ukiboot)).
The provider works around this by creating only the directory itself -
`/usr/local/cloud-config`, `0700`, never its ancestors - before the SDK's
write, using an openat/mkdirat walk that refuses to follow a symlink and
refuses an already-present entry unless it is a plain, root-owned directory.

**What the `0700` mode buys, precisely, and nothing more:**

- Only on the boot where the provider itself creates the directory (in
  practice, boot 1): for the narrow window between the provider's `mkdirat`
  and the SDK's own `open` a few milliseconds later, no non-root actor can
  pre-place a symlink, a FIFO, or the token file itself inside it.
- It buys **nothing on any later boot**. The directory already exists by
  then, the provider never `chmod`s or `chown`s an existing directory, and the
  platform itself widens the mode to `0770 root:admin` starting from the very
  next boot's `initramfs` stage. From that point a member of the `admin`
  group can pre-place the token file (or a symlink) exactly as if this fix did
  not exist.
- It is **not a boundary against a root-equivalent actor, and not a boundary
  against a hostPath-capable workload** - both already have equivalent or
  greater access to this path and to everything else under the persistent
  partition (see "The trust boundary in v1" above).
- It does **not** make `cluster.kairos.yaml` itself safe once it exists: the
  SDK's own `open` is path-based, follows a symlink, and has no
  `O_NOFOLLOW`/`O_EXCL`. A hazard planted after the provider's own checks but
  before the SDK's write is not something this provider can close; only an
  upstream fix to kairos-sdk can.

**Do not read the `0700` mode, or this fix in general, as protecting
`cluster_token`.** It is a narrow reduction in the window during which the
directory's owner and mode are decided, on the one boot that matters, nothing
more. A future platform change may widen the freshly-created mode to `0770
root:admin` immediately instead of from the second boot onward; that would
not change any of the above.

When an ancestor (`/usr` or `/usr/local`), the directory itself, or the
token-file target is in a state the provider cannot verify as safe - a
symlink, wrong owner, or wrong type, as opposed to simply not existing yet -
it withholds `cluster_token` and every bootstrap command entirely for that
boot: it emits an inert configuration instead of the real one, so the SDK's
write still happens but carries nothing worth reading. A merely **missing**
ancestor does not withhold: the SDK's own write then fails the identical
"not found" error either way, so withholding would only replace one legible
error with a second one. See
[Troubleshooting](./troubleshooting.md#first-boot-after-install-or-a-state-reset-never-bootstraps-d-3--f-ukiboot)
for the reason codes this produces and what to do about each.

**Two residual risks this fix does not close** (confirmed by a 2026-09-21 VM
run; see [Troubleshooting](./troubleshooting.md#first-boot-after-install-or-a-state-reset-never-bootstraps-d-3--f-ukiboot)
for the full detail and recovery steps): a planted non-regular, open-blocking
file (for example a FIFO) under `/usr/local/cloud-config` hangs
kairos-agent's own config scan unboundedly, before this provider's code ever
runs, and holds a shutdown inhibitor while doing so - an unreachable,
unrebootable node. This is present with or without this fix, is not specific
to this provider, and affects every Kairos cluster provider; recovery
requires removing the file from recovery media. Separately, a planted
`/usr/local/cloud-config` symlink is refused by this provider, but
kairos-init's own `10_accounting.yaml` chmod is not O_NOFOLLOW-safe and
follows that same symlink, corrupting whatever it points at (confirmed:
pointing it at `/etc` breaks `sshd` and non-root `bash`). This provider's
withhold reduces `cluster_token` disclosure only; it does not prevent, and
cannot prevent, that denial of service.

## Never clobber an existing cluster

A node configured `role: init` against an endpoint where a control plane already
answers is **refused** (a loud, terminal error directing you to `role:
controlplane`), rather than running `kubeadm init` and destroying the existing
cluster. This protects both Kairos-bootstrapped and externally-managed control
planes.

"Answers" means a TLS server completes a handshake at the endpoint and then
does anything but answer `GET /version` with a gateway error (502, 503 or 504)
from something other than an apiserver. A full answer with any other status
counts, and so do a connection closed, an answer cut off and no answer within
the 5-second bound once the handshake is done: the check errs towards
refusing, so an apiserver too busy to answer still counts. What does not
count:
- a load balancer in TCP mode with no backend yet, which accepts the
  connection and closes it (or holds it) without a handshake;
- a refused connection, or a connection or handshake that does not complete
  within 5 seconds (one bound covers connecting, the handshake and the answer);
- a server that does not speak TLS;
- a 502, 503 or 504 whose body is not a Kubernetes `Status` object, the answer
  of a load balancer that terminates TLS and has no backend.

The check does not verify the certificate, because there is no cluster CA
before `init`. It sends no credentials and reads at most 64 KiB of the answer.
Joins use the same check to wait for the control plane.

The guard protects against a configuration mistake, a second `role: init`
pointed at a live cluster. It is not a security control: whoever controls the
network path to the endpoint can make it answer either way. It also cannot
tell "no control plane yet" from "every control plane is down": if a fresh
node with `role: init` boots while all control planes behind the load balancer
are down, or the load balancer's health checks fail them all, it runs
`kubeadm init`. A node configured `role: init` that is already a member is
never re-initialized, whatever the check says; the exposure is a new or
reinstalled node carrying `role: init`. Give every node after the first
`role: controlplane` or `role: worker`.

## Exec hygiene

Every tool the provider runs is an absolute path in the booted image, started with
an environment the provider builds itself. Nothing is looked up on `PATH`, and
nothing else is inherited from the provider's own environment.

| Tool | Path | Environment |
|------|------|-------------|
| kubeadm | `/usr/bin/kubeadm` | `PATH=/usr/sbin:/usr/bin:/sbin:/bin` plus the proxy variables |
| kubectl | `/usr/bin/kubectl` | a tmpfs discovery cache (`/run/provider-kubernetes/kubectl-cache`), kuberc disabled, plus the proxy variables |
| ctr | `/usr/bin/ctr` | empty |
| systemctl | `/usr/bin/systemctl` | empty |
| etcdctl | `/usr/bin/etcdctl` | empty |

Why it matters on Kairos: `/usr/local` is the persistent partition and comes before
`/usr/bin` in the default `PATH`. A binary placed in `/usr/local/bin` - by an
operator, a sample script, or anyone with a one-time root write - would otherwise
run instead of the bundled, verified tool and survive image upgrades. Inherited
variables could also change what a tool does: `SYSTEMD_OFFLINE=1` turns
`systemctl restart kubelet` into a successful no-op, `CONTAINERD_ADDRESS` sends the
image import to another socket, a kuberc file injects kubectl flags such as
`--server`, and `GODEBUG` or `SSL_CERT_FILE` change TLS behavior. The helpers
kubeadm looks up itself (systemctl, kubelet, cp, mount, losetup, modprobe) use the
fixed `PATH` above, so they never come from `/usr/local` either.

Consequences to be aware of:

- **Proxy variables.** Only `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` (and their
  lowercase forms) are passed on. kubeadm copies them verbatim into the
  control-plane static pods and the kube-proxy DaemonSet, so credentials in a proxy
  URL are readable by anyone who can read those objects. `ALL_PROXY` and other
  `*_proxy` names are no longer copied. See
  [Configuration](./configuration.md#proxy-environment).
- **Not passed:** `KUBECONFIG`, `HOME`, `GODEBUG`, `SSL_CERT_FILE`/`SSL_CERT_DIR`,
  and any `KUBEADM_*`, `KUBERC`, `SYSTEMD_*` or `CONTAINERD_*` variable. Go runtime
  modes such as FIPS must come from how the tools were built, not from the
  environment.
- **Custom images** must install these tools at `/usr/bin`; otherwise the provider
  fails loudly, naming the tool and path.

### Daemons

containerd and the kubelet are started by systemd, not by the provider, and they
resolve a number of helpers by name. The image ships settings that keep those
lookups inside the read-only OS image:

- **`PATH` drop-ins.** `/usr/lib/systemd/system/containerd.service.d/50-provider-kubernetes-exec-path.conf`
  and the matching `kubelet.service.d` file set
  `Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin` - the same value the provider
  gives kubeadm. This covers the kubelet's `mount`, `umount`, `systemd-run`,
  `blkid`, `losetup` and `iptables` calls, containerd's own lookups, and everything
  they start, including CNI plugins (which inherit containerd's environment). The
  files live under `/usr/lib`, so an upgrade always replaces them, and because
  systemd collects drop-ins from every unit search directory they also apply to a
  stale unit copy on the persistent `/etc/systemd` (see below), which is the state
  an upgraded node is in until the one-time cleanup removes it.
- **Two lookups closed at the source.** The containerd drop-in also sets
  `CONTAINERD_DISABLE_IGZIP=1` and `CONTAINERD_DISABLE_PIGZ=1`, and
  `disabled_plugins` disables `io.containerd.differ.v1.erofs` and
  `io.containerd.snapshotter.v1.erofs`. Those are the three names containerd would
  look up and *not* find anywhere in the image - `igzip`, `unpigz` and `mkfs.erofs`
  - which is the one thing an appended `PATH` element could still answer (see
  below). containerd now skips those lookups entirely and uses its built-in Go gzip.
  The cost is zero on this image, which ships none of the three. A derived image
  that installs `pigz`/`igzip` for faster decompression must drop those two
  variables; one that wants erofs must remove the two plugin URIs and ship
  `erofs-utils`.
- **`runtime_path = "/usr/bin/containerd-shim-runc-v2"`** and
  **`BinaryName = "/usr/bin/runc"`** in containerd's config. The shim and runc are
  taken by absolute path, so neither the working directory, nor `PATH`, nor a
  directory next to containerd is ever searched - this holds even if the `PATH`
  drop-in is overridden.
- **Three `/opt` directories closed.** `/opt` is on the persistent partition.
  containerd's `opt` internal plugin is disabled, so it no longer prepends
  `/opt/containerd/bin` to the daemon's own `PATH` and `/opt/containerd/lib` to its
  `LD_LIBRARY_PATH`; the image verifier reads `/usr/lib/containerd/image-verifier/bin`
  instead of `/opt/containerd/image-verifier/bin` (it runs binaries from there on
  every image pull); and NRI launches plugins from `/usr/lib/nri/plugins` instead of
  `/opt/nri/plugins` (it launches every executable found there at each containerd
  start, and an NRI plugin can rewrite every container's OCI spec). The NRI directory
  ships empty. The image-verifier directory deliberately does **not**: it ships exactly
  one entry, `provider-kubernetes-image-verifier`, which pins bundled image references
  at pull time (see [Runtime image trust](#runtime-image-trust-r-imgprov)). That it
  holds exactly one root-owned, executable, regular file is asserted at build time,
  because containerd treats its own exec failure as a refusal: a mis-moded or
  wrong-architecture entry there would block **every** image pull on the node. NRI
  itself stays enabled, so plugins that connect over the NRI socket keep working.

One `/opt` path is **not** closed, because containerd offers no setting for it: its
CRI pod-sandbox code calls the deprecated NRI v0.1 client on every sandbox
create/delete, and that client appends `/opt/nri/bin` to containerd's own `PATH`, at
the first sandbox create and once per daemon, whether or not any such plugin exists.
Because it is appended and never prepended, it cannot shadow a binary the image
ships - it can only supply a name the image does not have. The three unconditional
such names are closed by the settings above; what remains depends on features this
image does not configure (FUSE mounts, checkpoint/`criu`, devmapper). Treat
`/opt/nri/bin` as a root-exec input on the node, and expect this to be re-checked at
every containerd bump.

### Unit files belong to the image

The units this provider owns - `containerd.service`, `kubelet.service`,
`provider-kubernetes-image-import.service`, `provider-kubernetes-unit-migrate.service`
and the kubeadm drop-in `kubelet.service.d/10-kubeadm.conf` - are installed in
`/usr/lib/systemd/system`, which is part of the booted image and is replaced
wholesale by every A/B upgrade. They carry no `[Install]` section and are enabled by
relative `../<unit>` symlinks the image ships in
`/usr/lib/systemd/system/multi-user.target.wants/`, so `systemctl is-enabled` reports
`static` and exits 0 (the exit code kubeadm's preflight reads).

Earlier releases installed them into `/etc/systemd/system`. On Kairos that is a
persistent bind mount which immucore refreshes from the image with `rsync --update`:
a copy there is replaced only when the new build's mtime happens to be newer, it
survives a rollback to an older OS, nothing ever deletes it, and `systemctl mask`
fails while it exists. The first boot of a release with image-owned units therefore
runs a one-time cleanup, `provider-kubernetes-unit-migrate.service`, before
containerd, the import unit and the kubelet start.

**The cleanup deletes only a copy that is byte-identical to something this project
shipped at that exact path.** It works from a fixed list of paths and a frozen set
of sha256 hashes - never a glob over the directory - and it walks each path
component without following symlinks. Anything else is **kept**: an edited copy, a
file we never shipped, a directory, a copy owned by another user or larger than
64 KiB, or any path it cannot check safely. Every kept file is named in the journal
with a reason, and the unit then **fails**, so a copy that is still shadowing an
image unit shows up in `systemctl --failed` instead of being silent.

A **symlink** at one of these paths is the one exception: it is left alone silently,
whatever it points at. It is never removed, never followed, never counted as kept
and never fails the unit, so `systemctl mask` keeps working. It appears only as an
`override` line in the summary's `overrides=` count. That also means a symlink
pointing at a unit file somewhere writable - not just a `mask` to `/dev/null` - is a
shadow this cleanup reports rather than flags: check `systemctl cat` and
`systemd-delta` if you need to know what a node is really running. It also reports - without touching
them - any remaining override of these units in
`/etc/systemd/system{,.control,.attached}`, `/run/systemd/system` and
`/usr/local/lib/systemd/system`. See
[Troubleshooting](./troubleshooting.md#the-unit-file-migration-unit-migrate) and
[Upgrades](./upgrades.md#unit-files-moved-into-the-image).

What this does **not** change: it is not a privilege boundary either. Every unit
directory that outranks `/usr/lib/systemd/system` is persistent and root-writable
(see the bullet below), so anyone with root can still override any of these units,
and the cleanup is deliberately conservative enough that it never deletes such an
override. What it fixes is that *our* files are now image content, so a unit change
takes effect on upgrade regardless of mtimes, a rollback runs the older image's own
units, and anything else in `/etc/systemd` is a visible addition rather than an
invisible stale copy.

This is an integrity measure, **not a privilege boundary**. Kairos keeps all
persistent state as bind mounts out of `/usr/local/.state`, so anyone who can write
`/usr/local` can already write `/etc/systemd`, `/opt`, `/var/lib/kubelet` and
`/etc/kubernetes`. What it does fix is the accident: a runtime or helper installed
under `/usr/local` by following upstream instructions silently replaces a root
component of the node and survives every A/B upgrade, which means a fix delivered in
a new image never takes effect. It also makes such drift visible.

What this does **not** cover:

- It stops name-based shadowing for the provider's own commands. It trusts the
  booted `/usr`: anyone who can change its contents (a tampered image, or an
  activated systemd-sysext overlay) controls these binaries.
- **The daemon settings are overridable by anyone with root.** systemd reads unit
  fragments and `<unit>.d/` drop-ins from `/etc/systemd/system` (persistent),
  `/etc/systemd/system.control`, `/run/systemd/system`,
  `/usr/local/lib/systemd/system` (persistent) and the top-level `service.d/`
  directories, all of which outrank `/usr/lib`; an activated systemd-sysext can
  overlay `/usr/lib` itself; and an `EnvironmentFile=` outranks `Environment=`, so
  a `PATH` line in `/var/lib/kubelet/kubeadm-flags.env` (persistent) or
  `/etc/default/kubelet` (rebuilt from the image each boot) wins over the drop-in.
- Kairos itself runs yip stage commands through a `sh` found on `PATH`, and plugin
  discovery scans `PATH`. The provider only removes this for its own execs.
- **Persistent inputs that run as root by design** are unchanged and out of scope:
  `/etc/kubernetes/manifests` (static pods), `/var/lib/kubelet` (`config.yaml`,
  `kubeadm-flags.env`), `/etc/cni/net.d` and `/opt/cni/bin`, `/etc/modprobe.d`
  (install directives), the FlexVolume directory
  `/usr/libexec/kubernetes/kubelet-plugins/volume/exec` (the kubelet runs
  `<driver> init` from it), `/var/lib/extensions` and `/var/lib/confexts` (sysext
  and confext images), and `/etc/ssl/certs`.
- Booting a new image therefore does not make a tampered node known-good: it
  replaces `/usr` and the image-owned units, and leaves every persistent path above
  exactly as it was.
- When a kubeadm run hits its deadline and is killed, a helper it started (for
  example the `cp -r` of the etcd data directory during an upgrade) can keep
  running; the provider stops waiting for it after 5 seconds.
- Commands run by linked Kairos libraries themselves are outside these checks; the
  provider's code paths are not known to reach them.

## Supply chain

- **Downloaded binaries** (kubeadm, kubectl, crictl, runc, CNI plugins) are pinned
  and **checksum-verified** against the publisher's HTTPS-served checksums during
  the image build.
- **kubelet and containerd** are built fully static from source (Hadron is musl),
  cloned at the version tag and pinned to the expected commit SHA.
- **Control-plane images** are resolved to digests from the bundled kubeadm's own
  image list, **cosign-verified** against the Kubernetes release signing identity
  where upstream signs them (pause, etcd and coredns must verify or the build
  fails), and pulled by that digest. `images.lock` in the image records each
  digest and whether it verified. The sandbox image is the version-matched
  `registry.k8s.io/pause`.
  Each image tarball records the exact reference kubeadm uses, for example
  `registry.k8s.io/pause:3.10.2`. Pulling by digest makes crane store a placeholder
  tag, so the build replaces that one name after the verified pull. It checks that
  the image config and layers are byte-for-byte unchanged, and CI and the
  end-to-end tests check that containerd lists each image under its exact
  reference.
  The bundle lives in `/system/provider-kubernetes/images`, part of the read-only
  OS image and not under the persistent `/opt`. At every boot the provider imports
  only the images listed in `images.lock`. It first checks that the directories,
  the lock file and each tarball are owned by root, not writable by group or
  others, not symlinks, and on the same filesystem as the provider binary, and that
  each tarball names exactly its lock reference. Image layers are not re-hashed at
  boot: containerd checks layer contents against the image configuration when it
  unpacks them. The bundle is trusted exactly as much as the provider binary beside
  it. Anyone who can change the booted OS image, or who boots with a writable root,
  can change both. On nodes with registry access, an image that fails these checks
  is pulled from the registry by tag instead.
  Images already in containerd's persistent store are not re-verified; a layer that
  is already unpacked is reused as is. A node booted from an older image restores
  and imports the old `/opt` copy.

### Runtime image trust (R-IMGPROV)

Be clear about where image trust ends, because it does not extend to runtime.

Verification happens twice, both before anything runs: at **build**, where each
image's index digest is resolved once and cosign-verified against the Kubernetes
release signing identity, with the result recorded per image in `images.lock`;
and at **boot import**, where `CheckTarPinned` requires each bundled archive's
`index.json` to name exactly the `manifestDigest` that `images.lock` pins. There
is **no runtime signature verification of a CRI pull.**

The consequence is specific. containerd authenticates bytes to digests
unconditionally -- content committed under a digest must hash to it -- but it
never authenticates the *tag to digest* mapping, which it takes from the
registry's response. So a successful CRI pull of a bundled reference replaces
verified bundle content with whatever that registry serves under the same name,
and from that point trust in that content is registry TLS plus the tag, not a
signature. Nothing on the node re-checks it afterwards: `images.lock` is the only
runtime link back to what was attested, and the boot import is the only thing
that consults it.

What reduces the exposure today is that nothing normally pulls. The bundle makes
every reference resolvable locally, so with the default `IfNotPresent` policy
kubeadm and the kubelet find each image present and never contact a registry;
IR-11 gates exactly that, asserting an air-gapped `kubeadm init` converges with
zero pull attempts. A benign pull on a connected node also no longer changes what
executes, since the attested content is already local and the pull only re-points
the name to the signed index.

#### What is enforced at pull time

The gap above is now closed at its source, for bundled references, by a
containerd **bindir image verifier**: `provider-kubernetes-image-verifier`, the
single entry in `/usr/lib/containerd/image-verifier/bin`. containerd execs it as
root on every CRI image pull, with the reference and the digest that reference
just resolved to, **before the content is used**, and refuses the pull if it
exits non-zero. The verifier reads `images.lock` -- through the same hardened,
no-follow, owner- and mode-checked walk the boot import uses -- and refuses when
a reference the lock pins resolved to a digest that entry does not attest.

State the property precisely: **the tag-to-digest binding of the references in
`images.lock` is checked at pull time against the digest recorded at build
time.** It is *not* runtime signature verification -- no signature is checked on
the node, and cosign never runs there. What the verifier does is re-impose the
build-time attestation on the one mapping containerd never authenticates.

Everything else is allowed, by design and necessarily: the verifier runs on
*every* CRI pull, so references the lock does not list -- every workload image on
the node -- must pass through untouched. This is a pin on the bundled references,
not an image policy engine. Digest-only references are out of scope too, since
they do not rely on the tag-to-digest binding and containerd already
authenticates their bytes. Entries recorded as unsigned (`verified: false`) are
still pinned, to the digest that was bundled; a refusal labels those
`UNSIGNED bundle pin` and never claims they were attested.

It is built to fail **open** on anything it cannot determine -- an absent,
unreadable or non-canonical `images.lock`, argv it cannot parse, a digest with no
algorithm at all -- and loudly, on its own syslog channel, because containerd
discards an allowing verifier's output entirely. Failing closed there would block
every pull on the node, including the repair container an operator would need, on
the strength of a file mode; and every input that could cause it is writable only
by someone who can already replace the verifier itself.

The IR-10 drift detectors remain, re-cast: they are a regression gate *behind*
this control -- they still cover the paths it cannot see (below) -- not the
mitigation.

#### What this does not cover

- **An operator can switch it off, and the config dump will not say so.**
  containerd routes CRI pulls through its legacy puller, which consults no
  verifier, whenever any of `registry.mirrors`, `registry.configs`,
  `registry.auths`, `discard_unpacked_layers`, `image_pull_with_sync_fs`,
  `disable_snapshot_annotations = false` or `max_concurrent_downloads` other than
  3 is set -- the last of which is a plain performance knob, compared against a
  hardcoded 3, so tuning it for a slow link costs you image verification.
  `containerd config dump` still reports `use_local_image_pull = false` in that
  state, so the obvious instrument does not reveal it. The daemon log does, once
  per start:

  ```sh
  sudo journalctl -u containerd --no-pager | grep -i 'local image pull mode'
  ```

  **To mirror a registry, use `registry.config_path` with
  `certs.d/<host>/hosts.toml`**, which keeps the verifier in the pull path. The
  shipped configuration already sets `config_path`, and that is deliberate: it
  makes the deprecated `registry.mirrors` form (removed in containerd 2.4) fail
  instead of bypassing silently. Be ready for how it fails, because it is loud but
  not obvious -- containerd refuses to load the CRI image plugin
  (`invalid cri image config: mirrors cannot be set when config_path is
  provided`), every plugin depending on it goes with it, the CRI API then answers
  `Unimplemented` so the kubelet has no runtime at all, and **containerd itself
  keeps running**. A node in that state looks like a kubelet problem; it is a
  containerd config problem.

  Two further settings to leave alone: `max_verifiers` must not be `0`, which
  disables every verifier rather than merely capping them, and raising the entry
  count in `bin_dir` beyond `max_verifiers` silently drops the excess in lexical
  order, which could crowd this verifier out of the invocation set.

  Replacing `/etc/containerd/config.toml` wholesale is worse than disabling the
  pin: it reverts `bin_dir` to containerd's default under the persistent,
  writable `/opt`, which is the hazard the exec-hygiene work above exists to
  close.
- **Root on the node defeats it.** In particular `ctr -n k8s.io images tag`
  re-points a tag with **no pull at all**, so the verifier never sees it, and
  `ctr images pull --local` and `ctr content fetch` are not gated either. These
  are the paths the IR-10 detectors still cover.
- **It gates pulls, not what is running.** A container started earlier keeps its
  content, and an image already in the store is never re-pulled, so the verifier
  never sees it. Nothing re-verifies the existing store.
- **The boot import is not gated** -- an import is not a pull. Bundle trust there
  is still `CheckTarPinned` plus the build-time cosign verification.
- **An attack and a legitimate retag are indistinguishable**, deliberately. The
  operational consequence is worth knowing before meeting it: if an upstream tag
  is re-pushed, or a pull-through mirror re-compresses layers or rewrites media
  types so the index digest changes, pulls of that reference are refused
  node-wide until the OS image is rebuilt with a new lock. The remedies are a
  digest-preserving mirror, a digest reference, or that rebuild.
- **A non-sha256 digest refuses bundled pulls.** Deliberate: allowing an
  algorithm we cannot compare would let a registry skip the pin by spelling the
  digest differently. The trade is bounded to the bundled references and fails
  loudly in CI rather than silently on a node.
- **The pull path now depends on this binary.** Its mode, architecture, static
  linking and liveness, and the shared lock walk it uses, affect every pull on
  the node rather than only boot. It carries a self-imposed 2 s budget inside
  containerd's 10 s one, and a crash in it allows the pull rather than refusing.

**Status: R-IMGPROV is prevented at the pull for `images.lock` references on a
default-configured node.** The image build asserts that the shipped verifier is
the sole, root-owned, statically linked, correct-architecture entry in its
directory, and runs it against the shipped `images.lock` three times -- allowing
an unlisted reference, allowing a bundled one at its attested digest, and
refusing it at another -- so a build that silently failed open cannot ship.

**The severity is Low rather than Medium**, because a node now reports what the
provider could observe about this control at every boot. The
`provider-kubernetes-image-import` unit logs one `verifier-report:` line per
observed fact -- the configured `bin_dir` and that directory's single entry, the
verifier plugin's own `max_verifiers` and `per_verifier_timeout`, whether the
plugin is listed in `disabled_plugins`, the CRI image-pull settings that route a
pull around every verifier, whether the running daemon reports a
deprecated-registry fallback, and whether containerd's default `bin_dir` under
the persistent `/opt` exists -- each tagged with the instrument it came from and
one of `ok` / `unexpected` / `unobserved`.

Read it for what it is. It is a list of observations, not a verdict: nothing in
it shows that any individual pull was routed through the verifier, and
`unexpected=0` is not evidence that the pin was applied to anything. The
settings come from `containerd config dump`, which re-reads
`/etc/containerd/config.toml` rather than asking the daemon, so each such fact
is reported `unobserved` unless the file can be shown to predate containerd's
start -- doubt is never reported as `ok`. That check compares file and process
timestamps, so it catches an accident, not tampering. Note which way the
evasions run: *backdating* the mtime does not hide an edit, it opens the gate,
and the dump then renders the edited value `unexpected` at error. What hides an
edit is leaving the mtime fresh, which buries the values behind `unobserved` for
one boot, or editing the file, using it, and restoring it. An `unexpected` fact logs at error level and
`unobserved` at warning; neither changes the unit's exit code, and the report
cannot fail a boot.

```sh
sudo journalctl -u provider-kubernetes-image-import --no-pager | grep verifier-report:
```

Grep the prefix rather than filtering by priority: the most dangerous state this
report can be in -- a config edited after containerd started, so the file no
longer describes the running daemon -- is reported `unobserved` at warning, not
error.

A boot whose clock is wrong produces that same shape with nothing edited, and the
report says so. Measured on a real node booted with its RTC 35 days behind the
image's build date: nine of the twelve facts came back `unobserved` while the
config was untouched. The cause is that the two independent estimates of
containerd's start are stamped against different clocks -- `/proc/<pid>` mtime is
fixed at the clock as it read when the daemon started, while the kernel recomputes
`btime` against the current clock -- so an NTP step after containerd started makes
them diverge by the size of the step, and no file mtime on the box can then be
ordered against the daemon's start. The provider takes the *earlier* estimate, so
the gate closes and doubt is still never reported as `ok`.

The same stale clock produces a second shape, depending on a race the provider
does not control: if the report runs *before* the clock is stepped, both
estimates come off the same wrong clock and agree, and what gives it away is
instead the config's mtime being in the future relative to the node's own clock.
The import unit has no ordering against `time-sync.target`, so either outcome is
normal.

In every one of these cases the detail reports only the ordering observation that
held -- the mtime is not earlier than the start, the two estimates differ, or the
mtime is in the future -- qualified by the same caveat: *a wrong or stepped clock
and a real edit both produce it*. The report deliberately never says which. That
is not hedging: anyone who can edit the config can also move the clock, so a
sentence that ruled an edit out would be a sentence an attacker could summon to
launder one.

Expect this on any node whose clock is behind the image build date at boot -- a
dead CMOS battery, a restored snapshot, or a board with no battery-backed RTC.
Read it as "this boot could not be ordered". It does not rule out an edit, and
there are three ways to tell the difference:

- `timedatectl` and `journalctl -u systemd-timesyncd` show whether the clock
  moved, and by how much.
- Compare `config.toml`'s mtime against another file baked into the same image
  (`/usr/lib/containerd/image-verifier/bin/provider-kubernetes-image-verifier`,
  say). Image-baked files share a build
  mtime; an edit does not.
- **The next clean boot is the real discriminator for a persistent edit.**
  Containerd then starts *after* the edit's mtime, the gate opens, the dump
  re-reads the edited file, and the bad value renders `unexpected` at error. An
  edit that survives on disk is therefore loud within one boot. An edit that is
  used and then reverted stays invisible to any mtime-based check -- that limit
  is inherent and is recorded in the package doc.

### The content observation

Beside the twelve facts the report emits one more line, which is not a fact and
is not counted in the summary:

```
verifier-report: config=image-baked installed="/etc/containerd/config.toml" reference="/system/provider-kubernetes/containerd/config.toml" installed-sha256=... reference-sha256=... detail="..."
```

The image ships a second, unmodified copy of the very file it installs at
`/etc/containerd/config.toml`, and this line reports whether the two are
byte-identical. It takes five values:

| Value | Meaning | Level |
|-------|---------|-------|
| `image-baked` | both read as regular files, bytes identical | info |
| `differs` | both regular files, contents not identical | info |
| `installed-not-regular` | the installed path is not a regular file (a FIFO, a symlink, a directory) | error |
| `installed-unreadable` | the installed path could not be read as a regular file: absent, refused, or swapped mid-read | error |
| `unavailable` | the reference copy could not be read, so no comparison was made | warn |

Both installed-side values log at **error** on purpose. Deleting or replacing
`/etc/containerd/config.toml` is the cheapest thing an actor who wants this line
quiet can do -- deleting it also closes the freshness gate, so the nine
config-file facts go `unobserved` and this line is the only one left describing
the config. Neither move may therefore land on a quieter value. `unavailable`
never describes a failure on the installed side -- but nor does it mean the
installed file read cleanly: a missing reference copy stops the comparison
before the installed file is opened. Its text says nothing about the installed
file either way.

**A hung filesystem degrades the report rather than blocking it.** Every
file the report reads -- the two config copies, the config's mtime, the
verifier directories and `/proc` -- is read with a 2-second limit per read, all
within the report's 15-second total. A regular file on a hung mount at
`/etc/containerd/config.toml` therefore yields `config=installed-unreadable` at
error, with the nine config-file facts `unobserved`, a few seconds later, and
`import-images` goes on to import the bundled images; the same hang on the
reference copy yields `unavailable`. The report never names the hang as the
cause, because a slow read and a hung one look the same from here.

**The report runs in a helper process, so a hang cannot hold the import.** On
a FUSE mount whose daemon never answers, a thread left waiting cannot be
interrupted, not even by SIGKILL, and a process with such a thread cannot
exit. So `import-images` runs the report in a child process (the same binary,
re-executed through `/proc/self/exe` with an empty environment) and gives up
on it if it has not signaled completion within 20 seconds, or has not exited
2 seconds after signaling. A parent is never held by a stuck child, so the
report costs the import at most about 22 seconds. When it gives up, the
parent logs one line of its own:

- `verifier-report: incomplete: the report helper ended or was abandoned before signaling completion; ...`
  at **error**: some or all of the report is missing, and no line says why.
- `verifier-report: the report helper signaled completion but did not exit within 2s and was abandoned; ...`
  at **warn**: the report above it is usually complete, but the helper is
  still stuck, typically in a read on a hung mount.
- `verifier-report: not run: the report helper could not be started; no observation was made`
  at **error**.

Every line ends by saying that any observation not logged above was not made.
None names a cause, because the parent cannot see one.

A helper that is stuck stays in the unit's cgroup until the mount is
released or the node reboots. systemd cannot kill it either, so stopping or
restarting `provider-kubernetes-image-import` spends four stop-timeout phases
on it before giving up; the unit sets `TimeoutStopSec=10s`, which caps that at
about 40 seconds (it would be six minutes at systemd's default). For a FUSE
mount, ending its daemon releases the helper at once, as does aborting the
connection: `echo 1 > /sys/fs/fuse/connections/<N>/abort`. A hung block
device under an ordinary filesystem (nbd, iSCSI, multipath with
`queue_if_no_path`) or a virtiofs share has no such escape, and the helper
stays until the device returns or the node reboots. Placing any of these
under the report's paths needs mount privileges, which would equally let you
hang containerd itself.

`differs` logs at **info**, and it names no cause. A difference fires on an
added comment exactly as readily as on a weakened setting, so it carries no
hazard information the nine value facts do not already carry -- those are where
a weakening shows up, each tied to a documented bypass. What this line adds is
*coverage*: the nine facts watch nine enumerated keys, so they say nothing about
`sandbox_image`, the generated `pinned_images` table, an added `imports`, or
whatever a future containerd release introduces. This line covers the whole
file. It is also the only observation in the report that involves no clock, so
it still renders on a node whose clock is wrong and whose nine config-file facts
have gone `unobserved`.

To find out what differs, diff the two paths the line names.

Expect `differs` permanently if you customize the installed file -- through a
cloud-config `write_files` stage that re-applies it on every boot, or by adding
`/etc/containerd` to your bind mounts. `/etc/containerd` is **not** persistent
on Kairos by default (it is an ephemeral tmpfs overlay, and `/etc/containerd` is
not one of the `PERSISTENT_STATE_PATHS`), so both files are restored from the
same image on every boot and move together across an upgrade or a rollback. A
one-off edit made by hand does not survive a reboot, and a difference therefore
means a live, same-boot change or a deliberate, re-applied customization -- not
accumulated drift.

**A match is not assurance, and the report says so on every run.** It describes
the two files as they were read during this run (they are hashed one after the
other, not atomically). It does not show which bytes the running daemon parsed,
which is why the closing `not-observed=` line carries that as clause (6), and
why a match never resolves an `unobserved` fact. Nor does it show that the
reference copy is the one the image shipped -- the code compares two paths and
observes nothing about the reference copy's provenance -- which is clause (7).
Three further limits are worth knowing explicitly:

- Restore the canonical file **without restarting containerd** and this line
  reads `image-baked` while the daemon still runs the configuration it parsed at
  start. The freshness gate catches that case; this comparison cannot.
- A bind mount placed over `/etc/containerd/config.toml` in the daemon's
  namespace leaves the on-disk file pristine while containerd parsed something
  else. That is stable rather than a race, and it is the strongest single reason
  this line may not license anything.
- It covers one file, not the effective configuration. `containerd config dump`
  merges the binary's own defaults, and `registry.config_path` points at
  `/etc/containerd/certs.d`, which this does not cover.

Both the installed file and the reference copy are root-writable, so this raises
the cost for an actor who can write `/etc/containerd` but not the image -- a
`hostPath` mount, a config-management agent, a mistake -- and not for root. An
attacker who can modify the image *build* gets a consistent pair for free, so
this line inherits the trust of the existing off-box machinery (provenance,
SBOM, digest-pinned bases) and adds nothing to it. The report never repairs the
file.

Two of those facts exist because the first implementation did not have them, and
the gap was measured rather than argued. `max_verifiers = 0` is a one-token edit
in the verifier plugin's own table (upstream compares `(i+1) > max_verifiers`, so
zero skips the first entry too, disabling every verifier), and adding the plugin
to `disabled_plugins` has the same effect while `containerd config dump` still
renders the table. On a live node, either one left a pull of a bundled reference
at a drifted digest SUCCEEDING while the report read `ok` for every fact it then
had. A self-report blind to the off-switches in its own control's configuration
is worse than no report, because it reads as reassurance.
- **`etcdctl` and `etcdutl`** are not downloaded separately: they are extracted
  from that verified etcd image, so they come from an attested digest and match
  the etcd version kubeadm deploys. CI checks that the shipped `/usr/bin` binaries
  are byte-identical to the ones inside the bundled etcd image.
- Base images and workflow actions are digest/SHA-pinned, the release's SBOM
  generator (syft) is pinned by sha256, and released images and binaries carry
  SLSA build-provenance and SBOM attestations (see
  [Testing](./testing.md#release-artifact-provenance)).

To check the etcd tools on an image yourself, compare three copies of `etcdctl`
with [crane](https://github.com/google/go-containerregistry), which reads images
without loading them into your local image store (a `docker load` would create or
overwrite your own `registry.k8s.io/etcd:<tag>`). All three hashes must match:

```sh
img=<your image>
dir=/system/provider-kubernetes/images
work="$(mktemp -d)"
docker run --rm --entrypoint cat "$img" "$dir/images.lock" > "$work/images.lock"
sel='.images[] | select(.ref | test("/etcd:"))'
ref="$(jq -r "$sel | .ref" "$work/images.lock")"
digest="$(jq -r "$sel | .digest" "$work/images.lock")"
tarball="$(jq -r "$sel | .tarball" "$work/images.lock")"

# 1. The shipped binary (docker create only materializes the filesystem; nothing runs).
n="$(docker create --pull never "$img" x)"
docker cp "$n:/usr/bin/etcdctl" - | tar -xOf - | sha256sum
docker rm "$n" >/dev/null

# 2. The binary inside the bundled etcd tarball (offline). Matching 1 proves the
#    image is internally consistent, not that it matches the attested digest.
docker run --rm --entrypoint cat "$img" "$dir/$tarball" > "$work/etcd.tar"
crane export - - < "$work/etcd.tar" | tar -xOf - usr/local/bin/etcdctl | sha256sum

# 3. The binary in the upstream etcd image at the digest images.lock records (needs
#    registry access). Matching 1 ties the shipped binary to that digest.
crane export --platform linux/amd64 "${ref}@${digest}" - | tar -xOf - usr/local/bin/etcdctl | sha256sum

rm -rf "$work"
```

Use `--platform linux/arm64` for an arm64 image.

CI runs comparisons 1 and 2 (plus `etcdutl`, file mode/owner, and the version) for every
supported minor.
