# provider-kubernetes: build and quality targets.
# The provider binary is named agent-provider-kubernetes (Kairos convention:
# kairos-agent discovers binaries prefixed with "agent-provider-").

BINARY  ?= agent-provider-kubernetes
# The containerd bindir image verifier (ADR-20). Deliberately NOT named
# agent-provider-*: that prefix is kairos-agent's provider-discovery namespace,
# and this binary is run by containerd, not by kairos-agent. Built with the same
# LDFLAGS and the same CGO_ENABLED=0 as the provider, which the image build
# asserts from the binary's own build info -- the final image is musl and
# containerd execs this file on every image pull, where a failed exec does not
# merely reject the pull, it fails it.
VERIFIER ?= provider-kubernetes-image-verifier
VERSION ?= dev
GO      ?= go
LDFLAGS := -X github.com/kairos-io/provider-kubernetes/version.Version=$(VERSION) -w -s

# Image build args. Defaults MUST match the Dockerfile ARG defaults so that an
# unset override behaves identically whether the image is built via `make image`
# or a bare `docker build`. The `image` target forwards every one of these, so a
# missing forward can never silently fall back to the Dockerfile default again.
KUBERNETES_VERSION ?= v1.37.0
# Commit SHA the version tags resolve to; pins the static from-source kubelet
# build. Update together with KUBERNETES_VERSION.
KUBERNETES_COMMIT  ?= f54c212e3a2f75d674b717a9b29052b20b60aefc
CRICTL_VERSION     ?= v1.37.0
CONTAINERD_VERSION ?= 2.3.5
# Commit SHA pinning the static from-source containerd build. Update together
# with CONTAINERD_VERSION.
CONTAINERD_COMMIT  ?= 1294c24a7da8e5a793ed378161673abe94118892
# renovate: datasource=github-releases depName=opencontainers/runc
RUNC_VERSION       ?= v1.5.3
# renovate: datasource=github-releases depName=containernetworking/plugins
CNI_PLUGINS_VERSION ?= v1.10.0
# Kairos OS base the image is built FROM. Defaults to the pure upstream Hadron
# (musl) OS, which kairos-init transforms into a Kairos system in the final stage
# (mirroring the canonical Kairos image build). Override to test another base.
# DIGEST-pinned (kairos#4203); must match the Dockerfile ARG defaults. Re-resolve
# with `docker buildx imagetools inspect <image:tag>` when bumping the tag.
KAIROS_BASE_IMAGE  ?= ghcr.io/kairos-io/hadron:v0.6.3@sha256:a5a4722531411b7dec68f5e2dae2ecd777616f6ca459f6e712ff492dfbf3410e
# kairos-init image used in the final stage. Defaults to the Dockerfile's pin:
# the kairos-init Kairos itself pairs with this Hadron (now versioned with the
# kairos monorepo, v4.x); override for testing.
KAIROS_INIT_IMAGE  ?= quay.io/kairos/kairos-init:v4.5.2@sha256:7de7999e8b8a3d80820968143609ea473da29ede14ff41a3579ea80f5418be3f
IMAGE              ?= kairos-kubeadm:$(VERSION)
# OCI revision and created labels, so the image does not carry the Hadron base's.
# created is the commit date, not the wall clock, so rebuilding the same commit
# yields the same image digest.
REVISION           ?= $(shell git rev-parse HEAD 2>/dev/null)
BUILD_DATE         ?= $(shell git show -s --format=%cI HEAD 2>/dev/null)

# e2e (ADR-13). The node image FROM-derives the kairos-kubeadm base so it reuses
# the checksum-verified toolchain. BASE_IMAGE defaults to the per-version
# kairos-kubeadm tag; E2E_NODE_IMAGE is the derived systemd-node image the
# harness runs. E2E_TIMEOUT is a never-hang backstop for the whole suite.
BASE_IMAGE       ?= kairos-kubeadm:$(KUBERNETES_VERSION)
E2E_NODE_IMAGE   ?= kairos-kubeadm-e2e-node:$(KUBERNETES_VERSION)
E2E_TIMEOUT      ?= 40m
# Tier-2 nightly suite runs heavier multi-container scenarios (HA, failure-status),
# so it carries a longer wall-clock ceiling than the per-PR Tier-1 suite. (The
# kubeadm-layer upgrade is validated on the libvirt VM boundary, not here -- ADR-13-B1.)
E2E_NIGHTLY_TIMEOUT ?= 90m

.PHONY: all build test vet fmt fmt-check lint tidy verify-pins image clean e2e-node-image e2e e2e-nightly

all: build

## build: compile the provider binary and the containerd image verifier into ./bin
build:
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o bin/$(VERIFIER) ./cmd/$(VERIFIER)

## test: run all tests with coverage
test:
	$(GO) test ./... -coverprofile=coverage.out

## vet: run go vet over the default build and over the e2e build tags
##
## `go vet ./...` compiles nothing under test/e2e: every file there is behind
## //go:build e2e, and the Tier-2 scenarios behind `e2e && nightly`. The second
## pass is the only type check those files get outside a real e2e run, so a
## compile break in them cannot wait for the nightly workflow to notice.
vet:
	$(GO) vet ./...
	$(GO) vet -tags "e2e nightly" ./test/e2e/...

## fmt: format the code in place
fmt:
	gofmt -s -w .

## fmt-check: fail if any file is not gofmt-clean
fmt-check:
	@out="$$(gofmt -s -l .)"; if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

## lint: run golangci-lint (must be installed)
lint:
	golangci-lint run

## tidy: sync go.mod/go.sum
tidy:
	$(GO) mod tidy

## verify-pins: fail if a digest-pinned base image drifts between Dockerfile and
## Makefile, or is not digest-pinned at all (kairos#4203 supply-chain guard), or
## the provider builder image's Go version drifts from the go.mod `go` directive.
verify-pins:
	@fail=0; \
	for var in KAIROS_BASE_IMAGE KAIROS_INIT_IMAGE; do \
	  df="$$(sed -n "s/^ARG $$var=//p" Dockerfile | head -1)"; \
	  mk="$$(sed -n "s/^$$var[[:space:]]*?=[[:space:]]*//p" Makefile | head -1)"; \
	  case "$$df" in *@sha256:*) : ;; *) echo "FAIL: Dockerfile $$var is not digest-pinned: '$$df'"; fail=1 ;; esac; \
	  if [ "$$df" != "$$mk" ]; then \
	    echo "FAIL: $$var drift:"; echo "  Dockerfile: $$df"; echo "  Makefile:   $$mk"; fail=1; \
	  else \
	    echo "ok: $$var = $$df"; \
	  fi; \
	done; \
	for kv in $$(sed -n 's/^ARG \([A-Z_]*_IMAGE\)=\([^[:space:]]*\).*/\1=\2/p' Dockerfile); do \
	  var="$${kv%%=*}"; val="$${kv#*=}"; \
	  if printf '%s\n' "$$val" | grep -Eq '@sha256:[a-f0-9]{64}$$'; then echo "ok: $$var digest-pinned"; \
	  else echo "FAIL: Dockerfile ARG $$var is not digest-pinned: '$$val'"; fail=1; fi; \
	done; \
	for img in $$(sed -n 's/^FROM[[:space:]][[:space:]]*\([^[:space:]]*\).*/\1/p' Dockerfile); do \
	  case "$$img" in '$${'*) : ;; *) printf '%s\n' "$$img" | grep -Eq '@sha256:[a-f0-9]{64}$$' \
	    || { echo "FAIL: Dockerfile FROM $$img is not digest-pinned"; fail=1; } ;; esac; \
	done; \
	bare="$$(grep -c 'curl -fsSL -o' Dockerfile || true)"; \
	if [ "$$bare" != 0 ]; then \
	  echo "FAIL: $$bare Dockerfile curl(s) fetch without --retry; a transient 429/504 then fails the whole build"; \
	  grep -n 'curl -fsSL -o' Dockerfile; fail=1; \
	else \
	  echo "ok: all $$(grep -c 'curl -fsSL --retry' Dockerfile) Dockerfile downloads retry transient errors"; \
	fi; \
	if grep -q curl scripts/install-syft.sh && ! grep -q -e --retry scripts/install-syft.sh; then \
	  echo "FAIL: scripts/install-syft.sh fetches without --retry"; fail=1; \
	else \
	  echo "ok: install-syft.sh download retries transient errors"; \
	fi; \
	if grep -Eq '^toolchain[[:space:]]' go.mod; then echo "FAIL: go.mod has a toolchain directive; the go directive is the single Go pin"; fail=1; fi; \
	gomod="$$(sed -n 's/^go[[:space:]][[:space:]]*//p' go.mod | head -1)"; \
	gob="$$(sed -n 's/^ARG GO_BUILDER_IMAGE=golang:\([0-9][0-9.]*\).*/\1/p' Dockerfile | head -1)"; \
	if [ -z "$$gomod" ] || [ "$$gomod" != "$$gob" ]; then \
	  echo "FAIL: Go toolchain drift: go.mod 'go $$gomod' != GO_BUILDER_IMAGE 'golang:$$gob'"; fail=1; \
	else \
	  echo "ok: go.mod go $$gomod = GO_BUILDER_IMAGE golang:$$gob"; \
	fi; \
	if [ "$$fail" != 0 ]; then echo "re-resolve with: docker buildx imagetools inspect <image:tag>"; exit 1; fi

## image: build the Kairos image bundling provider + kubeadm + containerd
## (requires Docker; supply-chain-verified downloads inside the Dockerfile).
image:
	docker build \
	  --build-arg KAIROS_BASE_IMAGE=$(KAIROS_BASE_IMAGE) \
	  --build-arg KAIROS_INIT_IMAGE=$(KAIROS_INIT_IMAGE) \
	  --build-arg KUBERNETES_VERSION=$(KUBERNETES_VERSION) \
	  --build-arg KUBERNETES_COMMIT=$(KUBERNETES_COMMIT) \
	  --build-arg CRICTL_VERSION=$(CRICTL_VERSION) \
	  --build-arg CONTAINERD_VERSION=$(CONTAINERD_VERSION) \
	  --build-arg CONTAINERD_COMMIT=$(CONTAINERD_COMMIT) \
	  --build-arg RUNC_VERSION=$(RUNC_VERSION) \
	  --build-arg CNI_PLUGINS_VERSION=$(CNI_PLUGINS_VERSION) \
	  --build-arg PROVIDER_VERSION=$(VERSION) \
	  --build-arg PROVIDER_REVISION=$(REVISION) \
	  --build-arg BUILD_DATE=$(BUILD_DATE) \
	  -t $(IMAGE) .

## e2e-node-image: build the systemd-as-PID1 node container image (ADR-13 E2),
## FROM-deriving the kairos-kubeadm base. If the base image is absent, build it
## first with: make image KUBERNETES_VERSION=$(KUBERNETES_VERSION) VERSION=$(KUBERNETES_VERSION) IMAGE=$(BASE_IMAGE)
e2e-node-image:
	@if ! docker image inspect $(BASE_IMAGE) >/dev/null 2>&1; then \
	  echo "ERROR: base image $(BASE_IMAGE) not found."; \
	  echo "Build it first:"; \
	  echo "  make image KUBERNETES_VERSION=$(KUBERNETES_VERSION) VERSION=$(KUBERNETES_VERSION) IMAGE=$(BASE_IMAGE)"; \
	  exit 1; \
	fi
	docker build \
	  --build-arg BASE_IMAGE=$(BASE_IMAGE) \
	  -f Dockerfile.e2e-node \
	  -t $(E2E_NODE_IMAGE) .

## e2e: run the tag-gated e2e suite (ADR-13 E1) against a real kubeadm node
## container. Builds the node image first. Requires Docker with privileged
## containers. The e2e files are behind //go:build e2e, so `make test` is
## unaffected.
e2e: e2e-node-image
	E2E_NODE_IMAGE=$(E2E_NODE_IMAGE) \
	E2E_KUBERNETES_VERSION=$(KUBERNETES_VERSION) \
	$(GO) test -tags e2e -count=1 -timeout $(E2E_TIMEOUT) -v ./test/e2e/...

## e2e-nightly: run the heavier Tier-2 (ADR-13 E4) scenarios that are too slow for
## per-PR (multi-CP stacked-etcd HA, pre-membership failure-status). It mirrors
## `e2e` but compiles the nightly-gated files too (-tags "e2e nightly", so
## //go:build e2e && nightly files are included) and allows a longer timeout. The
## kubeadm-layer upgrade is validated on the libvirt VM boundary, not here (ADR-13-B1).
e2e-nightly: e2e-node-image
	E2E_NODE_IMAGE=$(E2E_NODE_IMAGE) \
	E2E_KUBERNETES_VERSION=$(KUBERNETES_VERSION) \
	$(GO) test -tags "e2e nightly" -count=1 -timeout $(E2E_NIGHTLY_TIMEOUT) -v ./test/e2e/...

## clean: remove build artifacts
clean:
	rm -rf bin coverage.out
