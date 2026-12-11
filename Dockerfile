# Build a Kairos image that bundles provider-kubernetes plus kubeadm, kubelet,
# kubectl, containerd, runc and the CNI plugins. Every external binary download is
# checksum-verified against the publisher's HTTPS-served .sha256 file, fixing the
# unverified-curl supply-chain pitfall of the previous kubeadm provider.
#
# etcdctl and etcdutl (used for the pre-upgrade etcd snapshot, ADR-12-A1) are not
# downloaded at all: they are extracted from the etcd control-plane image the
# image-bundler stage already digest-pins, cosign-verifies and bundles, so they are
# static, version-matched to the etcd kubeadm deploys, and add no new download
# origin or pin.
#
# Base is the Kairos Hadron immutable OS (musl). We mirror the canonical Kairos
# image build flow (images/Dockerfile upstream): the base is a pure upstream OS
# that kairos-init transforms into a Kairos system in two phases (install, init).
# Because Hadron is musl, the official glibc-linked containerd and kubelet cannot
# exec; we build both fully static from source (kubeadm/kubectl/crictl/runc are
# already static and run on musl unchanged).
#
# Build:
#   docker build \
#     --build-arg KUBERNETES_VERSION=v1.37.0 \
#     --build-arg PROVIDER_VERSION=$(git describe --always) \
#     -t ghcr.io/<you>/kairos-kubeadm:<tag> .
#
# Convert the resulting Docker image to a bootable ISO/raw with auroraboot
# (https://kairos.io/docs/reference/auroraboot/). See samples/README.md.

# ----------------------------------------------------------------------------
# Versions: pinned by default. Bump together via build args. Base images are
# digest-pinned below (kairos#4203) for a reproducible, tamper-evident supply chain.
# ----------------------------------------------------------------------------
# Pure upstream Hadron base (musl). kairos-init transforms it into a Kairos OS in
# the final stage, exactly as the canonical Kairos image build does.
# All base images are DIGEST-pinned (image:tag@sha256:...) for a reproducible,
# tamper-evident supply chain (kairos#4203). The tag is kept for readability; the
# digest is the multi-arch index digest, so cross-arch builds still resolve the
# right manifest. When bumping a tag, re-resolve the digest
# (docker buildx imagetools inspect <image:tag>) and update both here and in the
# Makefile defaults that override these ARGs.
ARG KAIROS_BASE_IMAGE=ghcr.io/kairos-io/hadron:v0.6.3@sha256:a5a4722531411b7dec68f5e2dae2ecd777616f6ca459f6e712ff492dfbf3410e
# kairos-init must be the one Kairos itself pairs with this Hadron: a kairos-init
# older than its base cannot regenerate the initramfs (dracut -f ... fails).
# This pair is NOT "newest of each" -- it is the pair upstream actually ships.
# Hadron auto-releases twice a week and runs ahead of Kairos, so resolve the base
# from the Kairos release instead of taking the newest Hadron tag:
#   quay.io/kairos/hadron:<hadron>-core-amd64-generic-<kairos-tag>
# (see kairos-io/kairos .github/public-cloud/resolve-hadron-container-image.sh).
# Kairos v4.5.2, v4.5.0 and v4.4.0 all resolve to Hadron v0.6.3.
# NOTE kairos-init's numbering: it moved into the kairos monorepo and now shares
# the Kairos release version (v4.x). kairos-io/kairos-init is ARCHIVED, its 0.x
# line ending at v0.17.3 -- do not follow that line.
ARG KAIROS_INIT_IMAGE=quay.io/kairos/kairos-init:v4.5.2@sha256:7de7999e8b8a3d80820968143609ea473da29ede14ff41a3579ea80f5418be3f
# Provider toolchain: its tag MUST match the go.mod `go` directive (enforced by
# `make verify-pins`), so the image build never drifts from CI.
ARG GO_BUILDER_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
# TARGETARCH is BuildKit's automatic platform arg. It MUST NOT get a default:
# a default overrides the --platform value, and an arm64 build would then fetch
# and build amd64 Kubernetes binaries.
ARG TARGETARCH

# containerd and kubelet are ALWAYS built fully static from source: Hadron is
# musl, so the glibc-linked official releases cannot exec. A fully static binary
# runs on musl AND glibc. STATIC_BUILDER is the from-source toolchain (Debian Go,
# matching the validated recipe); patch-pinned (matches GO_BUILDER_IMAGE's pin
# level) so the from-source compiler is reproducible across Go patch releases.
# It deliberately tracks the Go MINOR that upstream Kubernetes builds every
# release in the supported window with (.go-version: 1.26.x for 1.35-1.37), at its
# latest patch, rather than the provider's Go: kubelet is upstream code, so it is
# compiled with the toolchain upstream qualifies it against. Move it to a newer
# Go minor only once upstream release branches do.
ARG STATIC_BUILDER_IMAGE=golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5

# Kubernetes (must be within the supported window the provider enforces at
# runtime: 1.35 / 1.36 / 1.37 as of September 2026).
ARG KUBERNETES_VERSION=v1.37.0
# Commit SHA the KUBERNETES_VERSION tag must resolve to. Used by the static
# from-source kubelet build to pin the clone to an immutable commit (a git tag is
# mutable; a commit SHA is content-addressed), matching the checksum discipline of
# the binary-download path. MUST be updated together with KUBERNETES_VERSION or
# the build fails loud.
ARG KUBERNETES_COMMIT=f54c212e3a2f75d674b717a9b29052b20b60aefc

# Container runtime stack.
ARG CONTAINERD_VERSION=2.3.5
# Commit SHA for CONTAINERD_VERSION (same rationale as KUBERNETES_COMMIT; used by
# the static from-source containerd build).
ARG CONTAINERD_COMMIT=1294c24a7da8e5a793ed378161673abe94118892
# renovate: datasource=github-releases depName=opencontainers/runc
ARG RUNC_VERSION=v1.5.3
# renovate: datasource=github-releases depName=containernetworking/plugins
ARG CNI_PLUGINS_VERSION=v1.10.0
ARG CRICTL_VERSION=v1.37.0

# Provider build version (injected into the binary via -ldflags).
ARG PROVIDER_VERSION=dev

# ----------------------------------------------------------------------------
# Stage: bring in the kairos-init binary. kairos-init is run as the very last
# step of the final image to transform the pure Hadron base into a Kairos system
# (install + init phases), mirroring the canonical Kairos image build.
# ----------------------------------------------------------------------------
FROM ${KAIROS_INIT_IMAGE} AS kairos-init

# ----------------------------------------------------------------------------
# Stage: build the provider binary.
# ----------------------------------------------------------------------------
FROM ${GO_BUILDER_IMAGE} AS provider-builder
ARG PROVIDER_VERSION
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
# Both binaries are built in ONE RUN so they share the module cache and this
# stage's CGO_ENABLED=0: agent-provider-kubernetes (the Kairos provider) and
# provider-kubernetes-image-verifier (the containerd bindir image verifier,
# ADR-20, installed into /usr/lib/containerd/image-verifier/bin below).
#
# Deliberately NO TARGETARCH/GOARCH plumbing. This stage carries no --platform,
# so BuildKit already runs it for TARGETPLATFORM and `go build` is native here --
# exactly how agent-provider-kubernetes has always been built. Adding a GOARCH
# cross-compile path would be a second, divergent way to produce the same
# binaries, and for the verifier a wrong-architecture file is not a cosmetic bug:
# containerd execs it on every image pull and an exec failure FAILS the pull, so
# it would block every pull on the node.
RUN go build \
      -ldflags "-X github.com/kairos-io/provider-kubernetes/version.Version=${PROVIDER_VERSION} -w -s" \
      -o /out/agent-provider-kubernetes . \
 && go build \
      -ldflags "-X github.com/kairos-io/provider-kubernetes/version.Version=${PROVIDER_VERSION} -w -s" \
      -o /out/provider-kubernetes-image-verifier ./cmd/provider-kubernetes-image-verifier

# Assert the two build settings both binaries depend on, from the build info
# recorded IN each binary (`go version -m`), not from this file's own ENV -- an
# ENV says what was intended, the build info says what happened:
#   - CGO_ENABLED=0, so the artifact is statically linked. The final image is
#     musl, and containerd execs the VERIFIER on every image pull: an entry it
#     cannot exec is returned as an ERROR, which fails the pull outright, so a
#     dynamically linked build would risk blocking every pull on the node,
#     workloads included. (The shipped file is re-checked for PT_INTERP in the
#     final stage; this catches it one layer earlier, at the cause.)
#   - the -X version.Version=${PROVIDER_VERSION} stamp actually reached each
#     binary. The verifier's syslog line carries that value, and a silently
#     unstamped build would report "dev" forever on a release image.
# The verifier's sha256 is recorded next to it so the final stage can prove the
# file it ships is byte-identical to this build output.
RUN set -eu; \
    for b in agent-provider-kubernetes provider-kubernetes-image-verifier; do \
      info="$(go version -m "/out/${b}")"; \
      printf '%s\n' "${info}" | grep -qE '^[[:space:]]*build[[:space:]]+CGO_ENABLED=0$' \
        || { printf '%s\n' "${info}" >&2; echo "FATAL: ${b} was not built with CGO_ENABLED=0; on this musl image a dynamically linked binary can fail to exec, and for the image verifier a failed exec blocks EVERY image pull on the node" >&2; exit 1; }; \
      printf '%s\n' "${info}" | grep -qF -- "-X github.com/kairos-io/provider-kubernetes/version.Version=${PROVIDER_VERSION} -w -s" \
        || { printf '%s\n' "${info}" >&2; echo "FATAL: the version stamp did not reach ${b}; it would report the wrong version for the lifetime of the image" >&2; exit 1; }; \
      printf '%s: %s\n' "${b}" "$(printf '%s\n' "${info}" | grep -E '^[[:space:]]*build[[:space:]]+GO(OS|ARCH)=' | tr -d '\t' | tr '\n' ' ')"; \
    done; \
    ( cd /out && sha256sum provider-kubernetes-image-verifier > provider-kubernetes-image-verifier.sha256 ); \
    echo "both binaries: CGO_ENABLED=0, version ${PROVIDER_VERSION}; verifier $(cat /out/provider-kubernetes-image-verifier.sha256)"

# ----------------------------------------------------------------------------
# Stage: download and verify Kubernetes binaries (kubeadm, kubectl, crictl).
#
# dl.k8s.io publishes a per-binary .sha256 file alongside each binary, served
# over HTTPS by the same origin. Verifying with sha256sum -c (against that
# canonical .sha256) gives us integrity from the publisher without hardcoding
# hashes here, while ensuring an unverified or tampered download fails the build.
# kubeadm/kubectl/crictl are already static and run on musl unchanged. kubelet is
# NOT downloaded here -- it is built static from source (see kubelet-build).
# ----------------------------------------------------------------------------
FROM alpine:3.24@sha256:3f4d6b32e26703c6082839234f43769d5046b3ac7c910033911d1e71d8cd630a AS k8s-binaries
ARG KUBERNETES_VERSION
ARG CRICTL_VERSION
ARG TARGETARCH
RUN apk add --no-cache curl ca-certificates
WORKDIR /bin

# Helper: download <name> and its <name>.sha256, then verify.
#
# Every curl here carries `--retry 5 --retry-connrefused --retry-max-time 300`.
# curl's --retry covers exactly the failures seen in CI: it retries timeouts and
# HTTP 408, 429, 500, 502, 503 and 504, with exponential backoff. A release asset
# that is genuinely absent still fails on the first try, because 404 is NOT a
# transient error -- so this adds patience, never blindness. --retry-max-time
# bounds the whole attempt so a broken mirror cannot hang the build (principle 4),
# and the sha256 check after each download is unchanged, so a retried fetch is
# verified exactly as a first-try fetch is.
RUN set -eux; \
    for bin in kubeadm kubectl; do \
      base="https://dl.k8s.io/${KUBERNETES_VERSION}/bin/linux/${TARGETARCH}"; \
      curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${bin}" "${base}/${bin}"; \
      curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${bin}.sha256" "${base}/${bin}.sha256"; \
      echo "$(cat ${bin}.sha256)  ${bin}" | sha256sum -c -; \
      rm "${bin}.sha256"; \
      chmod 0755 "${bin}"; \
    done

# crictl: published with a SHA256SUMS file alongside the release tarballs. tar run
# as root keeps the owner stored in the archive (the cri-tools tarball stores crictl
# as uid 1001), and COPY --from keeps the owner it finds, so set it explicitly.
RUN set -eux; \
    base="https://github.com/kubernetes-sigs/cri-tools/releases/download/${CRICTL_VERSION}"; \
    file="crictl-${CRICTL_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${file}" "${base}/${file}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${file}.sha256" "${base}/${file}.sha256"; \
    echo "$(cat ${file}.sha256)  ${file}" | sha256sum -c -; \
    tar -xzf "${file}"; \
    rm "${file}" "${file}.sha256"; \
    chown 0:0 crictl; \
    chmod 0755 crictl

# Every binary this stage hands to the final image must be a root:root 0755 regular
# file; scripts/verify-image-files.sh checks the same on the shipped image.
RUN set -eu; \
    bad="$(find kubeadm kubectl crictl ! \( -type f -user 0 -group 0 -perm 0755 \))"; \
    if [ -n "${bad}" ]; then echo "FATAL: not root:root 0755 regular files: ${bad}" >&2; exit 1; fi

# ----------------------------------------------------------------------------
# Stage: download and verify the runtime stack we DON'T build from source
# (runc, CNI). containerd is built static from source (see containerd-build);
# runc and the CNI plugins are already static and run on musl unchanged.
# ----------------------------------------------------------------------------
FROM alpine:3.24@sha256:3f4d6b32e26703c6082839234f43769d5046b3ac7c910033911d1e71d8cd630a AS runtime-binaries
ARG RUNC_VERSION
ARG CNI_PLUGINS_VERSION
ARG TARGETARCH
RUN apk add --no-cache curl ca-certificates
WORKDIR /bin

# runc: ships a PGP-signed runc.sha256sum that names files like "runc.amd64",
# so we download under that name (matching the sha256sum line), verify, then
# rename to plain "runc" for the final image.
RUN set -eux; \
    base="https://github.com/opencontainers/runc/releases/download/${RUNC_VERSION}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "runc.${TARGETARCH}"      "${base}/runc.${TARGETARCH}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o runc.sha256sum            "${base}/runc.sha256sum"; \
    grep "  runc.${TARGETARCH}$" runc.sha256sum | sha256sum -c -; \
    rm runc.sha256sum; \
    mv "runc.${TARGETARCH}" runc; \
    chmod 0755 runc

# CNI plugins: each release tarball has a matching <file>.sha256 sibling. The
# tarball stores root-owned entries today; chown anyway, since tar run as root
# keeps whatever owner the archive stores.
RUN set -eux; \
    base="https://github.com/containernetworking/plugins/releases/download/${CNI_PLUGINS_VERSION}"; \
    file="cni-plugins-linux-${TARGETARCH}-${CNI_PLUGINS_VERSION}.tgz"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${file}" "${base}/${file}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${file}.sha256" "${base}/${file}.sha256"; \
    echo "$(awk '{print $1}' ${file}.sha256)  ${file}" | sha256sum -c -; \
    mkdir -p cni && tar -xzf "${file}" -C cni; \
    rm "${file}" "${file}.sha256"; \
    chown -R 0:0 cni

# Every file this stage hands to the final image must be a root:root regular file
# with an exact mode: runc and the cni directory 0755, every CNI plugin 0755, and
# the two documentation files the plugins tarball also ships (LICENSE, README.md)
# 0644. Naming both modes exactly, instead of only excluding the group/other-write
# and setuid bits, means a plugin that arrived non-executable -- or any new entry a
# future tarball adds -- fails the build instead of passing a mode-range test.
# scripts/verify-image-files.sh makes the same assertions on the shipped image.
RUN set -eu; \
    bad_runc="$(find runc ! \( -type f -user 0 -group 0 -perm 0755 \))"; \
    bad_cni="$(find cni -mindepth 1 ! -name LICENSE ! -name README.md ! \( -type f -user 0 -group 0 -perm 0755 \))"; \
    bad_cni_doc="$(find cni -mindepth 1 \( -name LICENSE -o -name README.md \) ! \( -type f -user 0 -group 0 -perm 0644 \))"; \
    got="$(stat -c '%F|%u|%g|%a' cni)"; \
    if [ -n "${bad_runc}${bad_cni}${bad_cni_doc}" ] || [ "${got}" != "directory|0|0|755" ]; then \
      echo "FATAL: want root:root regular files, plugins 0755 and LICENSE/README.md 0644; runc: '${bad_runc}' plugins: '${bad_cni}' docs: '${bad_cni_doc}' cni: ${got}" >&2; exit 1; \
    fi

# ----------------------------------------------------------------------------
# Stage: build kubelet fully static from source.
#
# Hadron is musl; the glibc-linked official kubelet cannot exec. CGO_ENABLED=0
# produces a fully static binary that runs on musl AND glibc. The clone is pinned
# to an immutable commit (KUBERNETES_COMMIT); a mismatch fails the build loud.
# ----------------------------------------------------------------------------
FROM ${STATIC_BUILDER_IMAGE} AS kubelet-build
ARG KUBERNETES_VERSION
ARG KUBERNETES_COMMIT
ARG TARGETARCH
# Clone the version tag, then PIN to the expected commit (a tag is mutable; the
# commit SHA is immutable). Mismatch fails loud -- update KUBERNETES_COMMIT when
# bumping KUBERNETES_VERSION.
RUN git clone --depth 1 --branch "${KUBERNETES_VERSION}" \
      https://github.com/kubernetes/kubernetes /src \
 && got="$(git -C /src rev-parse HEAD)" \
 && if [ "${got}" != "${KUBERNETES_COMMIT}" ]; then \
      echo "kubernetes ${KUBERNETES_VERSION} resolved to ${got}, expected ${KUBERNETES_COMMIT}; update KUBERNETES_COMMIT to match KUBERNETES_VERSION" >&2; exit 1; \
    fi
# Fail loud if upstream qualified this release on a NEWER Go than STATIC_BUILDER
# provides (the builder would be missing Go fixes upstream ships with); warn when
# the Go minors differ so a builder minor bump is not forgotten.
RUN set -eu; \
    want="$(cat /src/.go-version)"; have="$(go env GOVERSION)"; have="${have#go}"; \
    if [ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -1)" != "$want" ]; then \
      echo "kubernetes ${KUBERNETES_VERSION} is qualified on Go ${want}; STATIC_BUILDER_IMAGE is Go ${have}; bump STATIC_BUILDER_IMAGE" >&2; exit 1; \
    fi; \
    [ "${want%.*}" = "${have%.*}" ] || echo "WARNING: kubelet built with Go ${have}; upstream Go minor is ${want%.*}" >&2; \
    echo "kubelet Go toolchain ${have} >= upstream .go-version ${want}"
WORKDIR /src
RUN set -eux; \
    V="${KUBERNETES_VERSION}"; \
    maj="$(echo "$V" | sed -E 's/^v([0-9]+)\..*/\1/')"; \
    min="$(echo "$V" | sed -E 's/^v[0-9]+\.([0-9]+)\..*/\1/')"; \
    LD="-s -w \
      -X k8s.io/client-go/pkg/version.gitVersion=${V} \
      -X k8s.io/component-base/version.gitVersion=${V} \
      -X k8s.io/client-go/pkg/version.gitMajor=${maj} \
      -X k8s.io/client-go/pkg/version.gitMinor=${min} \
      -X k8s.io/component-base/version.gitMajor=${maj} \
      -X k8s.io/component-base/version.gitMinor=${min} \
      -X k8s.io/client-go/pkg/version.gitTreeState=clean \
      -X k8s.io/component-base/version.gitTreeState=clean"; \
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" GOFLAGS=-mod=vendor \
      go build -ldflags "${LD}" -o /bin/kubelet ./cmd/kubelet; \
    [ "$(/bin/kubelet --version)" = "Kubernetes ${V}" ] || { echo "kubelet version ldflags wrong: $(/bin/kubelet --version)" >&2; exit 1; }

# ----------------------------------------------------------------------------
# Stage: build containerd + shim fully static from source.
#
# make STATIC=1 produces fully static containerd + shim (verified: "not a dynamic
# executable"); a fully static binary runs on musl AND glibc. The clone is pinned
# to an immutable commit (CONTAINERD_COMMIT); a mismatch fails the build loud.
# ----------------------------------------------------------------------------
FROM ${STATIC_BUILDER_IMAGE} AS containerd-build
ARG CONTAINERD_VERSION
ARG CONTAINERD_COMMIT
RUN apt-get update \
 && apt-get install -y --no-install-recommends make git \
 && rm -rf /var/lib/apt/lists/*
# Clone the version tag, then PIN to the expected commit (see KUBERNETES_COMMIT).
RUN git clone --depth 1 --branch "v${CONTAINERD_VERSION}" \
      https://github.com/containerd/containerd /src \
 && got="$(git -C /src rev-parse HEAD)" \
 && if [ "${got}" != "${CONTAINERD_COMMIT}" ]; then \
      echo "containerd v${CONTAINERD_VERSION} resolved to ${got}, expected ${CONTAINERD_COMMIT}; update CONTAINERD_COMMIT to match CONTAINERD_VERSION" >&2; exit 1; \
    fi
WORKDIR /src
# Lay the static binaries out under /bin/containerd/bin so the final stage can
# COPY the whole bin/ tree in one shot. ctr is built too: the boot-time image
# import (ADR-16) uses `ctr -n k8s.io images import`, and it must be static (musl).
RUN set -eux; \
    make STATIC=1 bin/containerd bin/containerd-shim-runc-v2 bin/ctr; \
    mkdir -p /bin/containerd/bin; \
    cp bin/containerd bin/containerd-shim-runc-v2 bin/ctr /bin/containerd/bin/

# ----------------------------------------------------------------------------
# Stage: pre-bundle the control-plane container images (ADR-16). Resolve the EXACT
# set from the bundled kubeadm (same source as the pause pin, so refs never drift),
# cosign-VERIFY each against the Kubernetes release identity, and fetch each with
# crane (daemonless) as a canonical single-platform OCI image LAYOUT archive --
# never docker-save, which carries no manifest document at all and so makes
# containerd synthesize one whose digest exists in no registry (ADR-16-A3,
# F-IMPORTBLOB). The tarballs + a digest lockfile
# (images.lock) are embedded in the read-only OS image at
# /system/provider-kubernetes/images and imported into containerd at boot, so a
# first boot converges with NO registry access (air-gap). Because the images land
# in the immutable OS with no later admission check, signature verification is done
# here at BUILD time (P5). CNI is intentionally NOT bundled (operator choice).
#
# The boot import is lock-driven and validating (ADR-16-A2, ADR-16-A3): it imports
# only the images.lock entries, PINS each archive to that entry's manifestDigest,
# and refuses any directory, lock or tarball that is not
# root-owned, is group/other-writable, is not a regular file or sits on another
# filesystem than the provider binary. The bundle's owner and mode are therefore
# set HERE (root:root, directory 0755, files 0644): COPY keeps each file's owner and
# mode from this stage, and fixing them in the final stage would store every
# tarball a second time in a new layer.
#
# The same run then extracts the static etcdctl + etcdutl into /tools (never
# /images), after the signature floor (etcd MUST verify) and images.lock are
# settled (ADR-12-A1), pinned to the per-platform MANIFEST digest the bundled etcd
# archive names and gated on that image's config digest equalling the one the
# bundled archive carries. Taking them from the
# verified etcd image rather than a separate download keeps one trust root and
# guarantees the tools match the etcd version kubeadm deploys for this release.
# TARGETARCH is passed explicitly: crane pull selects that platform from each
# verified multi-arch index (crane's implicit default is linux/amd64).
# ----------------------------------------------------------------------------
FROM alpine:3.24@sha256:3f4d6b32e26703c6082839234f43769d5046b3ac7c910033911d1e71d8cd630a AS image-bundler
ARG KUBERNETES_VERSION
ARG TARGETARCH
# crane + cosign are static Go binaries that run on musl; both are version-pinned
# and checksum-verified at install, matching the rest of the binary supply chain.
# renovate: datasource=github-releases depName=google/go-containerregistry
ARG CRANE_VERSION=v0.22.1
# renovate: datasource=github-releases depName=sigstore/cosign
ARG COSIGN_VERSION=v3.1.4
RUN apk add --no-cache curl ca-certificates
COPY --from=k8s-binaries /bin/kubeadm /usr/bin/kubeadm
# Install crane (checksum-verified against the release checksums.txt).
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) arch="x86_64" ;; \
      arm64) arch="arm64" ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://github.com/google/go-containerregistry/releases/download/${CRANE_VERSION}"; \
    asset="go-containerregistry_Linux_${arch}.tar.gz"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${asset}" "${base}/${asset}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o checksums.txt "${base}/checksums.txt"; \
    grep " ${asset}\$" checksums.txt | sha256sum -c -; \
    tar -xzf "${asset}" crane; install -m0755 crane /usr/bin/crane; \
    rm -f "${asset}" checksums.txt crane
# Install cosign (checksum-verified against the release cosign_checksums.txt).
RUN set -eux; \
    case "${TARGETARCH}" in amd64|arm64) : ;; *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; esac; \
    base="https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}"; \
    asset="cosign-linux-${TARGETARCH}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o "${asset}" "${base}/${asset}"; \
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 -o cosign_checksums.txt "${base}/cosign_checksums.txt"; \
    grep " ${asset}\$" cosign_checksums.txt | sha256sum -c -; \
    install -m0755 "${asset}" /usr/bin/cosign; \
    rm -f "${asset}" cosign_checksums.txt
# Resolve -> verify -> pull each control-plane image, write the digest lockfile,
# then extract etcdctl/etcdutl from the verified etcd image into /tools. In the same
# RUN (one layer), normalize the bundle to root:root, directory 0755, files 0644,
# and fail the build unless /images holds exactly that: flat, regular files only.
COPY build/bundle-images.sh /usr/local/bin/bundle-images.sh
RUN set -eu; \
    KUBERNETES_VERSION="${KUBERNETES_VERSION}" TARGETARCH="${TARGETARCH}" \
      OUT_DIR=/images TOOLS_DIR=/tools \
      sh /usr/local/bin/bundle-images.sh; \
    bad="$(find /images -mindepth 1 ! -type f)"; \
    if [ -n "${bad}" ]; then echo "FATAL: /images must hold only regular files; found: ${bad}" >&2; exit 1; fi; \
    chown -R 0:0 /images; \
    chmod 0755 /images; \
    find /images -mindepth 1 -maxdepth 1 -type f -exec chmod 0644 {} +; \
    got="$(stat -c '%F|%u|%g|%a' /images)"; \
    if [ "${got}" != "directory|0|0|755" ]; then echo "FATAL: /images is ${got}, want directory|0|0|755" >&2; exit 1; fi; \
    bad="$(find /images -mindepth 1 ! \( -type f -user 0 -group 0 -perm 0644 \))"; \
    if [ -n "${bad}" ]; then echo "FATAL: /images entries not root:root 0644 regular files: ${bad}" >&2; exit 1; fi; \
    echo "bundle layout: /images root:root 0755, $(find /images -mindepth 1 -type f | wc -l) root:root 0644 files"

# ----------------------------------------------------------------------------
# Final stage: a Kairos image with everything wired up.
#
# Order matters: we lay down every bundled binary and config FIRST, then run
# kairos-init LAST so the install/init phases (which regenerate the kernel/initrd
# and wire the installer machinery) see the final on-disk layout.
# ----------------------------------------------------------------------------
FROM ${KAIROS_BASE_IMAGE}
ARG KUBERNETES_VERSION

# --- Kubernetes binaries -----------------------------------------------------
# kubeadm/kubectl/crictl are the verified official static binaries; kubelet is
# built static from source (musl base). etcdctl/etcdutl are the static binaries
# from the cosign-verified etcd image kubeadm pins for this release (ADR-12-A1).
COPY --from=k8s-binaries  /bin/kubeadm  /usr/bin/kubeadm
COPY --from=kubelet-build  /bin/kubelet  /usr/bin/kubelet
COPY --from=k8s-binaries  /bin/kubectl  /usr/bin/kubectl
COPY --from=k8s-binaries  /bin/crictl   /usr/bin/crictl
COPY --from=image-bundler /tools/etcdctl /usr/bin/etcdctl
COPY --from=image-bundler /tools/etcdutl /usr/bin/etcdutl

# --- Container runtime -------------------------------------------------------
# containerd + shim are built static from source; runc and CNI are verified
# official static binaries.
COPY --from=containerd-build /bin/containerd/bin/ /usr/bin/
COPY --from=runtime-binaries /bin/runc            /usr/bin/runc
RUN mkdir -p /opt/cni/bin
COPY --from=runtime-binaries /bin/cni/            /opt/cni/bin/

# --- Provider binary --------------------------------------------------------
# kairos-agent discovers binaries named agent-provider-* under /system/providers.
COPY --from=provider-builder /out/agent-provider-kubernetes /system/providers/agent-provider-kubernetes

# --- Static configuration ---------------------------------------------------
# COPY from the build context keeps each file's mode from the checkout, which
# depends on the umask it was made with (0664 under umask 002), so set 0644.
#
# --chmod also lands on any PARENT DIRECTORY the COPY has to create, and whether it
# does is builder-dependent: on Docker 26.1 with BuildKit v0.32 the directories come
# out 0755, while on Docker 29.6 with the containerd image store the same Dockerfile
# leaves them 0644 (reported against f5e0ad0, reproduced there on BuildKit v0.31 and
# v0.32 and on the docker-container driver; the layer tar itself records
# drw-r--r--). A 0644 directory is not traversable by anything but root, and the
# image's own gate rejects it. Create every directory these COPYs would otherwise
# create, with an explicit mode, so the result cannot depend on the builder.
RUN set -eux; \
    for d in /etc/containerd; do \
      mkdir -p "${d}"; chown 0:0 "${d}"; chmod 0755 "${d}"; \
    done

COPY --chmod=0644 containerd/config.toml                 /etc/containerd/config.toml
COPY --chmod=0644 sysctl/k8s.conf                        /etc/sysctl.d/k8s.conf
COPY --chmod=0644 modules-load/k8s.conf                  /etc/modules-load.d/k8s.conf

# Fail the build, on whatever builder runs it, if any directory holding the files
# above is not a root:root 0755 directory. scripts/verify-image-files.sh asserts the
# same on the shipped image; this catches it in the build that caused it, before an
# image reaches the release gate.
RUN set -eu; \
    bad=""; \
    for d in /etc/containerd /etc/sysctl.d /etc/modules-load.d; do \
      got="$(stat -c '%F|%u|%g|%a' "${d}")"; \
      [ "${got}" = "directory|0|0|755" ] || bad="${bad} ${d} is ${got},"; \
    done; \
    if [ -n "${bad}" ]; then echo "FATAL: want root:root 0755 directories;${bad%,} want directory|0|0|755" >&2; exit 1; fi; \
    echo "static configuration directories: root:root 0755"

# --- systemd units (ADR-19 U2, F-UNITPATH) -----------------------------------
# Every unit this provider owns lives in /usr/lib/systemd/system, which is part of
# the booted image and is replaced wholesale by each A/B upgrade. NOT in
# /etc/systemd/system: on Kairos that is a persistent bind immucore refreshes with
# `rsync -aquAX` (update-only, no --delete), which means a copy there is replaced
# only when the new build's mtime happens to be newer, survives a rollback to an
# older OS, can never be removed by an upgrade, and makes `systemctl mask` fail.
# Moving the units here makes unit content a property of the booted image;
# provider-kubernetes-unit-migrate.service removes the copies earlier releases
# left behind on existing nodes.
#
# None of these units has an [Install] section, so `systemctl is-enabled` reports
# "static" and exits 0 (systemd v260.2 src/shared/install.c:62-69,3197-3203 and
# src/systemctl/systemctl-is-enabled.c:140-154), which is what kubeadm's preflight
# ServiceCheck reads, and `systemctl disable` cannot leave an invisible persistent
# override behind. They are enabled by the relative links created below.
#
# The directories are created explicitly with owner and mode instead of being left
# to the COPYs: --chmod also lands on any parent directory a COPY has to create,
# and whether it does is builder-dependent (0755 on Docker 26.1 with BuildKit v0.32,
# 0644 on Docker 29.6 with the containerd image store), and a 0644 directory is
# traversable only by root -- systemd would not be able to read the units.
RUN set -eux; \
    for d in /usr/lib/systemd/system \
             /usr/lib/systemd/system/kubelet.service.d \
             /usr/lib/systemd/system/multi-user.target.wants; do \
      mkdir -p "${d}"; chown 0:0 "${d}"; chmod 0755 "${d}"; \
    done

COPY --chmod=0644 usr-lib-systemd/containerd.service                       /usr/lib/systemd/system/containerd.service
COPY --chmod=0644 usr-lib-systemd/kubelet.service                          /usr/lib/systemd/system/kubelet.service
COPY --chmod=0644 usr-lib-systemd/provider-kubernetes-image-import.service /usr/lib/systemd/system/provider-kubernetes-image-import.service
COPY --chmod=0644 usr-lib-systemd/provider-kubernetes-unit-migrate.service /usr/lib/systemd/system/provider-kubernetes-unit-migrate.service
COPY --chmod=0644 usr-lib-systemd/kubelet.service.d/10-kubeadm.conf        /usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf

# Enable the four units the only way an image can, and the way systemd documents:
# a symlink in multi-user.target.wants NAMED after the unit. systemd adds the
# dependency from the ENTRY name and reads the target only to compare basenames
# (v260.2 src/core/load-dropin.c:62-73,75-98,100), so the target is deliberately
# RELATIVE (`../<unit>`): it stays correct inside an image, a sysext hierarchy or a
# chroot, and it can never point into a persistent directory. `ln -sfn` keeps the
# step idempotent if a base image ever ships one of these names.
RUN set -eux; \
    for u in containerd.service kubelet.service \
             provider-kubernetes-image-import.service \
             provider-kubernetes-unit-migrate.service; do \
      ln -sfn "../${u}" "/usr/lib/systemd/system/multi-user.target.wants/${u}"; \
    done

# Fail the build if the layout above is not exactly what U2 promises: root:root
# 0755 directories, no [Install] section in any unit (which would make
# `systemctl is-enabled` report "disabled" and `systemctl disable` stick a
# persistent override into /etc), a relative `../<unit>` symlink for each unit, and
# no provider-owned name anywhere under /etc/systemd. scripts/verify-image-files.sh
# asserts the same on the shipped image, for the release image and the e2e node
# image (S19-11); this catches it in the build that caused it.
RUN set -eu; \
    bad=""; \
    for d in /usr/lib/systemd/system /usr/lib/systemd/system/kubelet.service.d \
             /usr/lib/systemd/system/multi-user.target.wants; do \
      got="$(stat -c '%F|%u|%g|%a' "${d}")"; \
      [ "${got}" = "directory|0|0|755" ] || bad="${bad} ${d} is ${got},"; \
    done; \
    for u in containerd.service kubelet.service \
             provider-kubernetes-image-import.service \
             provider-kubernetes-unit-migrate.service; do \
      l="/usr/lib/systemd/system/multi-user.target.wants/${u}"; \
      got="$(stat -c '%F' "${l}" 2>/dev/null || echo missing)"; \
      [ "${got}" = "symbolic link" ] || bad="${bad} ${l} is ${got}, want a symbolic link,"; \
      got="$(readlink "${l}" 2>/dev/null || echo missing)"; \
      [ "${got}" = "../${u}" ] || bad="${bad} ${l} points at ${got} not ../${u},"; \
      if grep -q '^\[Install\]' "/usr/lib/systemd/system/${u}"; then \
        bad="${bad} /usr/lib/systemd/system/${u} still has an [Install] section,"; \
      fi; \
    done; \
    if [ -d /etc/systemd ]; then \
      stray="$(find /etc/systemd -maxdepth 4 \
        \( -name containerd.service -o -name kubelet.service \
           -o -name 'provider-kubernetes-*.service' -o -name kubelet.service.d \) -print)"; \
      if [ -n "${stray}" ]; then \
        printf '%s\n' "${stray}" >&2; \
        bad="${bad} the paths above are provider-owned names under /etc/systemd,"; \
      fi; \
    fi; \
    if [ -n "${bad}" ]; then echo "FATAL: image-owned unit layout (ADR-19 U2);${bad%,}" >&2; exit 1; fi; \
    echo "image-owned units: /usr/lib/systemd/system, static, linked with ../<unit>, nothing under /etc/systemd"

# --- Daemon exec path (ADR-19 U1, F-UNITPATH) --------------------------------
# Image-only drop-ins that give containerd and the kubelet -- and every helper,
# shim and CNI plugin they start -- a PATH that stays inside the read-only image
# (internal/hostexec.ChildPATH). They go under /usr/lib, NOT /etc/systemd: /etc is
# a persistent bind on Kairos refreshed with `rsync --update`, so an /etc copy
# would only reach an upgraded node when the new build's mtime happens to be newer,
# whereas systemd collects drop-ins from every unit search directory (so these
# apply even to a stale /etc fragment) and /usr/lib is replaced wholesale by every
# A/B upgrade. --chmod=0644 because COPY would otherwise keep the checkout's mode
# (0664 under umask 002); COPY's default owner is 0:0. The two <unit>.d directories
# are created here rather than by the COPYs: --chmod also lands on a parent directory
# the COPY creates, and whether it does is builder-dependent (0755 on Docker 26.1 with
# BuildKit v0.32, 0644 on Docker 29.6 with the containerd image store -- QA report
# against f5e0ad0), and a 0644 directory is traversable only by root.
RUN set -eux; \
    for d in /usr/lib/systemd/system/containerd.service.d \
             /usr/lib/systemd/system/kubelet.service.d; do \
      mkdir -p "${d}"; chown 0:0 "${d}"; chmod 0755 "${d}"; \
    done

COPY --chmod=0644 usr-lib-systemd/containerd.service.d/50-provider-kubernetes-exec-path.conf /usr/lib/systemd/system/containerd.service.d/50-provider-kubernetes-exec-path.conf
COPY --chmod=0644 usr-lib-systemd/kubelet.service.d/50-provider-kubernetes-exec-path.conf    /usr/lib/systemd/system/kubelet.service.d/50-provider-kubernetes-exec-path.conf

# Image-only replacements for the two containerd directories that default into the
# persistent /opt and whose contents containerd EXECUTES as root: the image-verifier
# bin_dir (run on every pull) and the NRI plugin_path (launched at every daemon
# start). containerd/config.toml points both here; see the comments there for the
# plugin IDs and the upstream defaults. The NRI one ships empty, which is the same
# "nothing to run" state a stock node has, except that this one lives on the
# read-only image; the verifier bin_dir ships exactly one entry (ADR-20, installed
# further down -- it needs the bundled images.lock to exist first).
# Modes are set explicitly per directory rather than via mkdir's umask (PR #37).
#
# /etc/containerd/certs.d is the third directory and the odd one out: it is the
# registry.config_path containerd/config.toml sets, it is OPERATOR-owned (/etc is
# persistent on Kairos by design, which is the point -- a node operator must be
# able to add certs.d/<host>/hosts.toml), and containerd never executes anything
# from it. It ships empty, which is a measured no-op: nothing stats config_path,
# and a host with no entry resolves to the default registry host. It exists so the
# remedy a verifier refusal points at has a home, and so that setting config_path
# -- which is what turns the deprecated `mirrors` form into containerd's own
# immediate failure instead of a silent image-verifier bypass -- costs nothing.
RUN set -eux; \
    for d in /usr/lib/containerd /usr/lib/containerd/image-verifier \
             /usr/lib/containerd/image-verifier/bin /usr/lib/nri /usr/lib/nri/plugins \
             /etc/containerd/certs.d; do \
      mkdir -p "$d"; chown 0:0 "$d"; chmod 0755 "$d"; \
    done

# Same check for the directories this block adds: the drop-in directories above,
# the two containerd executes from, and certs.d. A 0644 directory here would make
# systemd unable to read the drop-in as anything but root, which is how the /etc
# ones were caught.
RUN set -eu; \
    bad=""; \
    for d in /usr/lib/systemd/system/containerd.service.d /usr/lib/systemd/system/kubelet.service.d \
             /usr/lib/containerd /usr/lib/containerd/image-verifier \
             /usr/lib/containerd/image-verifier/bin /usr/lib/nri /usr/lib/nri/plugins \
             /etc/containerd/certs.d; do \
      got="$(stat -c '%F|%u|%g|%a' "${d}")"; \
      [ "${got}" = "directory|0|0|755" ] || bad="${bad} ${d} is ${got},"; \
    done; \
    if [ -n "${bad}" ]; then echo "FATAL: want root:root 0755 directories;${bad%,} want directory|0|0|755" >&2; exit 1; fi; \
    echo "daemon exec-path directories: root:root 0755"

# --- Pre-bundled control-plane images (ADR-16, ADR-16-A2, ADR-16-A3) --------
# Embed the control-plane image tarballs and images.lock (fetched, verified and
# named by the image-bundler stage) in /system/provider-kubernetes/images: part of
# the read-only OS image, on the same filesystem as the provider binary above, in
# no systemd-sysext hierarchy, and NOT under /opt (persistent on Kairos, so a copy
# there could be changed on the node and would outlive an image upgrade). The
# import oneshot runs `agent-provider-kubernetes import-images`, which imports only
# the images.lock entries after checking owner, mode, file type, filesystem, the
# canonical OCI-layout structure and the entry's manifestDigest, so a first boot
# converges with no registry access (air-gap).
# No chmod/chown here: the image-bundler stage already set root:root 0755/0644, and
# COPY creates /system/provider-kubernetes and the images directory as root 0755
# (verified on BuildKit v0.13.2 and v0.32.2). scripts/verify-bundle-refs.sh asserts
# the owner and mode of the whole path on the shipped image.
COPY --from=image-bundler /images /system/provider-kubernetes/images

# --- containerd bindir image verifier (ADR-20, R-IMGPROV) -------------------
# containerd execs every entry of its image-verifier bin_dir, as root, on every
# CRI image pull, and may refuse the pull. This installs the one entry: the
# verifier that refuses a pull which re-points a reference images.lock pins at a
# digest the build did not attest. It must come AFTER the bundle COPY above,
# because the build-time cases below run it against the SHIPPED images.lock.
#
# No --chmod: `go build` output is already 0755 and COPY --from preserves the
# mode, while --chmod also lands on the parent directories a COPY creates in a
# builder-dependent way (see the drop-in note above), and the parents here were
# just created and asserted at 0755.
COPY --from=provider-builder /out/provider-kubernetes-image-verifier /usr/lib/containerd/image-verifier/bin/provider-kubernetes-image-verifier

# Gate the install in the build, the same way the final stage already runs
# `kubeadm config images list` below. Identity and ELF shape first, then THREE
# REAL EXEC CASES -- which is the part that matters, because containerd reads ANY
# non-zero exit as a refusal and an exec that FAILS (a 0644 file, a directory, a
# dynamically linked or wrong-architecture binary) is returned as an error, which
# fails the pull outright. A bad file here blocks every image pull on the node,
# workloads included.
#
# Identity: a regular root:root 0755 file, the SOLE entry of bin_dir, and
# byte-identical to the build output (the sha256 the builder stage recorded).
# Shape: ELF64 little-endian, the same e_machine as the image's own kubeadm
# (which this stage already executes, so it is a known-good reference for
# TARGETARCH without naming architectures here), and NO PT_INTERP -- the
# static-link assertion on the shipped artifact, complementing the build-info
# CGO_ENABLED=0 check in provider-builder.
#
# The exec cases:
#   (i)   an unlisted reference exits 0 with EMPTY stdout -- proves a working
#         executable of the right architecture, proves unpinned references are
#         allowed (which is what keeps every workload pull working), and proves
#         an allow says nothing (containerd discards an allow's output, so
#         anything written there is noise an operator can never see);
#   (ii)  the FIRST images.lock reference at its REAL digest exits 0 with empty
#         stdout. This is the non-negotiable case: it proves the lock PATH, the
#         file mode and the canonical parse all work on the SHIPPED layout. A
#         wrong lock path degrades the control to a silent no-op that cases (i)
#         and (iii) would both still pass;
#   (iii) the same reference at a length-preserving digest the lock does not pin
#         exits exactly 1 and explains itself on STDOUT (containerd reads the
#         reason from stdout only). Exactly 1, not just non-zero: a 2 would mean
#         a panic or a flag-parse exit, which this binary must never produce.
# A variant that bundles NO control-plane images takes the explicit no-bundle
# branch, which asserts the same silent allow -- so the build always knows which
# of the two it produced instead of quietly skipping the pinned cases. The branch
# is chosen by the bundle DIRECTORY, not by images.lock: a lock that moved or
# failed to ship would otherwise look like "nothing to enforce" and pass, while
# leaving the verifier failing open on every pull.
#
# Fields are read with grep/sed because the image ships no jq; stdin comes from
# /dev/null and -stdin-media-type is always passed, so the invocation matches
# containerd's argv (pkg/imageverifier/bindir/bindir.go runVerifier).
RUN --mount=type=bind,from=provider-builder,src=/out,dst=/pb \
    set -eu; \
    bin=/usr/lib/containerd/image-verifier/bin; \
    v="${bin}/provider-kubernetes-image-verifier"; \
    got="$(stat -c '%F|%u|%g|%a' "${v}")"; \
    [ "${got}" = "regular file|0|0|755" ] \
      || { echo "FATAL: ${v} is ${got}, want regular file|0|0|755" >&2; exit 1; }; \
    n="$(ls -A "${bin}" | wc -l)"; \
    [ "${n}" -eq 1 ] \
      || { ls -la "${bin}" >&2; echo "FATAL: ${bin} holds ${n} entries, want exactly 1; containerd execs every entry os.ReadDir lists, directories included" >&2; exit 1; }; \
    want="$(cut -d' ' -f1 < /pb/provider-kubernetes-image-verifier.sha256)"; \
    gotsum="$(sha256sum < "${v}" | cut -d' ' -f1)"; \
    [ "${gotsum}" = "${want}" ] \
      || { echo "FATAL: ${v} is sha256 ${gotsum}, but provider-builder produced ${want}" >&2; exit 1; }; \
    ident="$(od -An -tu1 -j0 -N6 "${v}" | tr -s ' ' | sed 's/^ //;s/ $//')"; \
    [ "${ident}" = "127 69 76 70 2 1" ] \
      || { echo "FATAL: ${v} is not a little-endian 64-bit ELF (e_ident '${ident}', want '127 69 76 70 2 1')" >&2; exit 1; }; \
    mach="$(od -An --endian=little -tu2 -j18 -N2 "${v}" | tr -d ' ')"; \
    kmach="$(od -An --endian=little -tu2 -j18 -N2 /usr/bin/kubeadm | tr -d ' ')"; \
    [ "${mach}" = "${kmach}" ] \
      || { echo "FATAL: ${v} is ELF machine ${mach}, but this image's kubeadm is ${kmach}; a wrong-architecture verifier blocks EVERY image pull" >&2; exit 1; }; \
    phoff="$(od -An --endian=little -tu8 -j32 -N8 "${v}" | tr -d ' ')"; \
    phentsize="$(od -An --endian=little -tu2 -j54 -N2 "${v}" | tr -d ' ')"; \
    phnum="$(od -An --endian=little -tu2 -j56 -N2 "${v}" | tr -d ' ')"; \
    [ "${phnum}" -gt 0 ] && [ "${phentsize}" -ge 56 ] \
      || { echo "FATAL: ${v} has an unreadable ELF program-header table (phoff ${phoff}, phentsize ${phentsize}, phnum ${phnum})" >&2; exit 1; }; \
    i=0; \
    while [ "${i}" -lt "${phnum}" ]; do \
      ptype="$(od -An --endian=little -tu4 -j"$(( phoff + i * phentsize ))" -N4 "${v}" | tr -d ' ')"; \
      [ "${ptype}" != 3 ] \
        || { echo "FATAL: ${v} has a PT_INTERP segment, i.e. it is dynamically linked; build it with CGO_ENABLED=0" >&2; exit 1; }; \
      i=$(( i + 1 )); \
    done; \
    [ ! -e /opt/containerd/image-verifier ] \
      || { ls -la /opt/containerd/image-verifier >&2; echo "FATAL: the image ships /opt/containerd/image-verifier, which is containerd's DEFAULT bin_dir and lives on the Kairos-persistent, writable /opt. If an operator replaces /etc/containerd/config.toml wholesale, bin_dir reverts to that default: it must be absent, so the revert lands on a missing directory (an explicit no-exec OK, bindir.go:62-67) instead of a root-exec-on-every-pull hook in a writable directory" >&2; exit 1; }; \
    mt=application/vnd.oci.descriptor.v1+json; \
    zero=sha256:0000000000000000000000000000000000000000000000000000000000000000; \
    out="$("${v}" -name docker.io/library/nginx:1.27 -digest "${zero}" -stdin-media-type "${mt}" </dev/null)" \
      || { echo "FATAL: the verifier did not allow an unlisted reference; every workload pull on the node would be refused" >&2; exit 1; }; \
    [ -z "${out}" ] \
      || { echo "FATAL: the verifier wrote to stdout while ALLOWING an unlisted reference: '${out}'" >&2; exit 1; }; \
    imgdir=/system/provider-kubernetes/images; \
    lock="${imgdir}/images.lock"; \
    if [ -d "${imgdir}" ] && [ ! -e "${lock}" ]; then \
      ls -la "${imgdir}" >&2; \
      echo "FATAL: ${imgdir} exists but ${lock} does not, so the verifier has nothing to enforce and FAILS OPEN on every pull while this gate would otherwise report success" >&2; exit 1; \
    fi; \
    if [ ! -d "${imgdir}" ]; then \
      out="$("${v}" -name registry.k8s.io/pause:3.10.2 -digest "${zero}" -stdin-media-type "${mt}" </dev/null)" \
        || { echo "FATAL: this variant bundles nothing, so the verifier must allow every pull, but it refused" >&2; exit 1; }; \
      [ -z "${out}" ] \
        || { echo "FATAL: this variant bundles nothing and the verifier must stay silent, but it wrote: '${out}'" >&2; exit 1; }; \
      echo "image verifier: ${v} root:root 0755, sole entry, static, sha256 ${gotsum}; this variant bundles no images at all (${imgdir} absent), so allow-and-stay-silent is the whole contract"; \
    else \
      entry="$(grep -m1 '"ref"' "${lock}")" \
        || { echo "FATAL: ${lock} has no image entry to check the verifier against" >&2; exit 1; }; \
      ref="$(printf '%s\n' "${entry}" | sed -n 's/.*"ref"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"; \
      dig="$(printf '%s\n' "${entry}" | sed -n 's/.*"digest"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"; \
      case "${ref}" in */*:*) : ;; *) echo "FATAL: no usable <host>/<name>:<tag> ref in ${lock}: '${ref}'" >&2; exit 1 ;; esac; \
      case "${dig}" in sha256:????????????????????????????????????????????????????????????????) : ;; \
        *) echo "FATAL: no usable digest for ${ref} in ${lock}: '${dig}'" >&2; exit 1 ;; esac; \
      out="$("${v}" -name "${ref}" -digest "${dig}" -stdin-media-type "${mt}" </dev/null)" \
        || { echo "FATAL: the verifier refused ${ref} at the digest ${lock} attests; every control-plane pull would be refused. Is ${lock} where the verifier reads it?" >&2; exit 1; }; \
      [ -z "${out}" ] \
        || { echo "FATAL: the verifier wrote to stdout while ALLOWING the attested ${ref}: '${out}'" >&2; exit 1; }; \
      rc=0; \
      out="$("${v}" -name "${ref}" -digest "${zero}" -stdin-media-type "${mt}" </dev/null)" || rc=$?; \
      [ "${rc}" -eq 1 ] \
        || { echo "FATAL: the verifier exited ${rc} for ${ref} at an unpinned digest, want exactly 1" >&2; exit 1; }; \
      case "${out}" in *REFUSED*) : ;; \
        *) echo "FATAL: the refusal reason on stdout does not say REFUSED: '${out}'" >&2; exit 1 ;; esac; \
      echo "image verifier: ${v} root:root 0755, sole entry, static, sha256 ${gotsum}; allows unlisted silently, allows ${ref} at ${dig}, refuses it at another digest with REFUSED"; \
    fi

# Pin containerd's pod-sandbox (pause) image to the EXACT version the bundled
# kubeadm expects for this Kubernetes minor, instead of a hardcoded tag. kubeadm
# bumps the pause version per release (e.g. 3.10.1 in 1.35 -> 3.10.2 in 1.36/1.37);
# a stale tag means containerd pulls a different pause than kubeadm pre-pulled
# (duplicate image / drift -- pitfall C4). Resolved from kubeadm at build time so
# it always matches the bundled toolchain. kubeadm is static and runs here on musl.
RUN set -eux; \
    pause="$(/usr/bin/kubeadm config images list \
      --kubernetes-version "${KUBERNETES_VERSION}" \
      --image-repository registry.k8s.io | grep -E '/pause:[0-9]')"; \
    test -n "${pause}"; \
    sed -i "s#^\([[:space:]]*sandbox_image[[:space:]]*=\).*#\1 \"${pause}\"#" /etc/containerd/config.toml; \
    grep -q "sandbox_image = \"${pause}\"" /etc/containerd/config.toml; \
    echo "pinned containerd sandbox_image to ${pause}"

# Pin every BUNDLED reference in containerd's CRI image config, not just the
# sandbox (ADR-20 ordering condition; see the pinned_images comment in
# containerd/config.toml for why this has to ship with the image verifier). The
# refs are version-specific, so the table is generated from the SHIPPED
# images.lock here, the same way sandbox_image is generated from kubeadm above.
#
# Insertion is head/cat/tail rather than `sed r`, because the anchor is a TOML
# table header full of '[', '.' and '"' and escaping it into a sed address is how
# that kind of line gets silently mismatched. Writing with `cat > "${cfg}"`
# truncates in place, so the file keeps its 0644 mode.
RUN set -eu; \
    cfg=/etc/containerd/config.toml; \
    lock=/system/provider-kubernetes/images/images.lock; \
    hdr='[plugins."io.containerd.cri.v1.images".pinned_images]'; \
    hits="$(grep -cF "${hdr}" "${cfg}")"; \
    [ "${hits}" -eq 1 ] \
      || { echo "FATAL: ${cfg} has ${hits} '${hdr}' table headers, want exactly 1" >&2; exit 1; }; \
    if [ ! -e "${lock}" ]; then \
      # Equivalent to "this variant bundles nothing": the image-verifier gate
      # above already refuses a bundle directory that exists without its lock.
      echo "pinned_images: this variant bundles no images.lock; only the sandbox entry is pinned"; \
    else \
      refs="$(sed -n 's/.*"ref"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${lock}")"; \
      [ -n "${refs}" ] || { echo "FATAL: no image refs in ${lock}" >&2; exit 1; }; \
      : > /tmp/pinned; \
      for ref in ${refs}; do \
        case "${ref}" in */*:*) : ;; *) echo "FATAL: unusable ref '${ref}' in ${lock}" >&2; exit 1 ;; esac; \
        key="${ref#*/}"; key="${key%:*}"; \
        printf '    bundled-%s = "%s"\n' "$(printf '%s' "${key}" | tr '/' '-')" "${ref}" >> /tmp/pinned; \
      done; \
      dups="$(cut -d'=' -f1 /tmp/pinned | sort | uniq -d)"; \
      [ -z "${dups}" ] \
        || { echo "FATAL: two bundled refs reduce to the same pinned_images key:${dups}" >&2; exit 1; }; \
      ln="$(grep -nF "${hdr}" "${cfg}" | cut -d: -f1)"; \
      { head -n "${ln}" "${cfg}"; cat /tmp/pinned; tail -n "+$(( ln + 1 ))" "${cfg}"; } > /tmp/config.toml; \
      cat /tmp/config.toml > "${cfg}"; \
      rm -f /tmp/pinned /tmp/config.toml; \
      for ref in ${refs}; do \
        grep -qF "= \"${ref}\"" "${cfg}" \
          || { echo "FATAL: ${ref} is bundled but not pinned in ${cfg}" >&2; exit 1; }; \
      done; \
      echo "pinned_images: $(printf '%s\n' "${refs}" | wc -l) bundled refs pinned, plus sandbox"; \
    fi

# --- Reference copy of the installed containerd config (ADR-20-A3) ----------
# Ship a SECOND, unmodified copy of the file this image installs at
# /etc/containerd/config.toml, so the boot self-report can compare CONTENT and
# not only timestamps, and so an operator who sees a difference can diff the two
# paths to find out what it is.
#
# This MUST come after the LAST mutation of the installed file -- the
# sandbox_image sed and the pinned_images splice above -- or every node would
# report a difference, on every boot, with nothing wrong. A copy here plus the
# digest check below is self-evidently correct at a glance, which a precomputed
# digest would not be; that was the deciding reason to ship the file rather than
# its hash. The copy also gives the operator something to diff against, which a
# bare digest cannot.
#
# NOTE there is no `cmp` in this image (nor `diff`): the comparison is done with
# sha256sum, which is present. Do not "simplify" this to cmp.
#
# Both hashes here and in the ordering guard below are taken WITHOUT a pipe.
# This Dockerfile has no SHELL directive, so RUN is /bin/sh with no pipefail,
# and `$(sha256sum f | cut ...)` takes cut's exit status: a missing file yields
# an empty string and status 0. Two missing files then compare equal and the
# guard passes having checked nothing (security review R-20-A3-3). A bare
# assignment from a command substitution carries that command's status, which
# set -e does see; the -n test is a second, independent net. Do not
# reintroduce the pipe.
#
# The directory mode is set EXPLICITLY rather than through COPY --chmod, whose
# effect on the PARENT directory is builder-dependent -- 0755 on Docker
# 26.1/BuildKit 0.32 but 0644 on Docker 29.6 with the containerd store, and a
# 0644 directory is traversable by nothing but root.
#
# /system is image content on Kairos, which is the whole point: /etc/containerd
# is an ephemeral tmpfs overlay (RW_PATHS in /system/oem/00_rootfs.yaml, and
# /etc/containerd is NOT one of the PERSISTENT_STATE_PATHS), so both files are
# restored from this image on every boot and move together across an upgrade or
# a rollback. A record under /etc would share one writable directory with its
# own subject and be worth nothing.
RUN set -eu; \
    cfg=/etc/containerd/config.toml; \
    ref=/system/provider-kubernetes/containerd/config.toml; \
    dir="$(dirname "${ref}")"; \
    mkdir -p "${dir}"; \
    chown root:root "${dir}"; \
    chmod 0755 "${dir}"; \
    cat "${cfg}" > "${ref}"; \
    chown root:root "${ref}"; \
    chmod 0644 "${ref}"; \
    a="$(sha256sum "${cfg}")"; a="${a%% *}"; \
    b="$(sha256sum "${ref}")"; b="${b%% *}"; \
    [ -n "${a}" ] && [ -n "${b}" ] \
      || { echo "FATAL: could not hash ${cfg} or ${ref}" >&2; exit 1; }; \
    [ "${a}" = "${b}" ] \
      || { echo "FATAL: ${ref} (${b}) is not byte-identical to ${cfg} (${a}) right after copying it" >&2; exit 1; }; \
    echo "reference config copied: ${b}"

# --- Boot-time setup --------------------------------------------------------
# There is no `systemctl enable` here any more (ADR-19 U2): it writes ABSOLUTE
# symlinks into the persistent /etc/systemd/system (systemd v260.2
# src/shared/install.c:572-601), which is the trap this release removes, and it
# needs an [Install] section, which these units deliberately no longer have. The
# units are enabled by the relative multi-user.target.wants links created with
# them above. Modules and sysctls still load from /etc/modules-load.d and
# /etc/sysctl.d, which are per-boot overlay content on Kairos, not persistent.

# Record the bundled Kubernetes version on the image (OS_VERSION style banner
# kept short; the provider also detects/enforces the version at runtime).
RUN echo "BUNDLED_KUBERNETES_VERSION=${KUBERNETES_VERSION}" >> /etc/os-release

# --- kairos-init: transform the pure Hadron base into a Kairos system --------
# Mirrors the canonical Kairos image build (images/Dockerfile): two phases in one
# RUN -- "install" then "init" -- no "validate". This runs LAST so it sees every
# bundled binary/config above. kairos-init regenerates the kernel/initramfs and
# wires the installer machinery; without it kairos-installer.service exits 1 and
# auto-install does not fire on the LiveCD.
#
# kairos-init's --version is strict semver. A release passes its tag (v0.4.0),
# which is used as is so KAIROS_VERSION reports the release. Anything else (a
# git SHA, 'dev') is lifted into a synthesized semver, with the SHA/string kept
# as semver build metadata after '+'.
ARG PROVIDER_VERSION
# OCI provenance: links the published package back to the repo + records the
# provider/Kubernetes versions baked in. Applied to every build (local, CI, release).
LABEL org.opencontainers.image.source="https://github.com/kairos-io/provider-kubernetes" \
      org.opencontainers.image.description="Kairos provider-kubernetes: kubeadm + provider, Kubernetes ${KUBERNETES_VERSION}" \
      org.opencontainers.image.version="${PROVIDER_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN --mount=type=bind,from=kairos-init,src=/kairos-init,dst=/kairos-init \
    set -eux; \
    semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'; \
    if printf '%s' "${PROVIDER_VERSION}" | grep -Eq "${semver}"; then \
      image_version="${PROVIDER_VERSION}"; \
    else \
      sanitized=$(printf '%s' "${PROVIDER_VERSION}" | tr -c 'A-Za-z0-9-' '-' | sed 's/^-*//; s/-*$//'); \
      image_version="v0.0.0-dev+${sanitized:-unset}"; \
    fi; \
    /kairos-init -l debug -s install -m generic -t false --version "${image_version}"; \
    /kairos-init -l debug -s init    -m generic -t false --version "${image_version}"

# Ordering guard for the reference copy above (ADR-20-A3). kairos-init runs last
# and regenerates a great deal of the system. If it -- or any step added here
# later -- ever rewrites /etc/containerd/config.toml, the reference copy
# silently stops matching and EVERY node reports config=differs on EVERY boot,
# forever, with nothing actually wrong. Fail the BUILD instead, where one person
# sees it once, rather than in the field where the whole fleet sees a benign
# alarm and learns to ignore the channel.
#
# The same step asserts the config fits the self-report's read cap
# (maxConfigBytes in internal/verifierreport/content.go; a unit test keeps the
# two numbers equal). A config over the cap hashes as a read failure, and an
# equal-size pair over it logs config=installed-unreadable at ERROR on every
# boot of every node, forever, with nothing wrong (R-20-A3-6). The runtime
# classification is right -- the file could not be read whole -- so the fix
# is that such an image never ships.
RUN set -eu; \
    cfg=/etc/containerd/config.toml; \
    ref=/system/provider-kubernetes/containerd/config.toml; \
    a="$(sha256sum "${cfg}")"; a="${a%% *}"; \
    b="$(sha256sum "${ref}")"; b="${b%% *}"; \
    [ -n "${a}" ] && [ -n "${b}" ] \
      || { echo "FATAL: could not hash ${cfg} or ${ref}" >&2; exit 1; }; \
    [ "${a}" = "${b}" ] \
      || { echo "FATAL: ${cfg} (${a}) no longer matches its reference copy ${ref} (${b}). A build step AFTER the copy -- kairos-init, or something added since -- rewrote the installed config. Move the reference copy after that step, or every node will report config=differs on every boot." >&2; exit 1; }; \
    max_config_bytes=1048576; \
    size="$(wc -c < "${cfg}")"; \
    [ "${size}" -le "${max_config_bytes}" ] \
      || { echo "FATAL: ${cfg} is ${size} bytes, over the ${max_config_bytes}-byte read cap of the verifier self-report. Every node would report config=installed-unreadable at error on every boot with nothing wrong. Shrink the config or raise maxConfigBytes in internal/verifierreport/content.go together with this value." >&2; exit 1; }; \
    echo "reference config still matches the installed config after kairos-init (${size} bytes, cap ${max_config_bytes})"

# Provenance labels the Hadron base would otherwise leak into this image: its
# revision, created, title and url point at kairos-io/hadron, so set our own.
# They come last so a new commit or build date does not invalidate the
# kairos-init layer above. An unset PROVIDER_REVISION/BUILD_DATE leaves the
# label empty rather than inheriting Hadron's value.
ARG PROVIDER_REVISION=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.revision="${PROVIDER_REVISION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.title="provider-kubernetes" \
      org.opencontainers.image.url="https://github.com/kairos-io/provider-kubernetes"
