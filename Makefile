# wsl-webauthn-pam build orchestration.
#
# The real cross-platform, fully-pinned CI lives in .github/workflows/; this
# Makefile is a convenience wrapper for local development and mirrors the same
# release layout.
#
# Windows bridge: prefer a native `cargo.exe` when present on PATH (real MSVC
# build), otherwise cross-compile to a self-contained GNU/LLVM target (see the
# ARCH/GNU_TARGET mapping below; rustup target add <GNU_TARGET>).

CARGO ?= cargo
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

# A single mapping from the host CPU to (a) the release arch label used by
# release.yaml (`x86_64` | `aarch64`) and (b) the matching Windows bridge
# cross-target. Deriving both from one input keeps the tarball name, the bridge
# .exe architecture and the release workflow's naming coherent, and
# `arm64`/`amd64` are normalized so a macOS/ARM spelling cannot leak into an
# artifact name. An unsupported architecture is a hard error (see the checks in
# `bridge`/`release`) instead of a mislabeled x86_64 build.
HOST_ARCH := $(shell uname -m)
ifeq ($(HOST_ARCH),x86_64)
  ARCH := x86_64
  GNU_TARGET := x86_64-pc-windows-gnu
else ifeq ($(HOST_ARCH),amd64)
  ARCH := x86_64
  GNU_TARGET := x86_64-pc-windows-gnu
else ifeq ($(HOST_ARCH),aarch64)
  ARCH := aarch64
  GNU_TARGET := aarch64-pc-windows-gnullvm
else ifeq ($(HOST_ARCH),arm64)
  ARCH := aarch64
  GNU_TARGET := aarch64-pc-windows-gnullvm
else
  ARCH :=
  GNU_TARGET :=
endif

# The local release layout mirrors release.yaml exactly — the tarball root is a
# single `wsl-webauthn-pam-<version>-<arch>/` directory, and SHA256SUMS covers
# the tarballs (not the files inside them). `make deb` builds the matching
# Debian/Ubuntu package from the same binaries.
PKG_DIR := wsl-webauthn-pam-$(VERSION)-$(ARCH)
STAGE_DIR := build/$(PKG_DIR)
TARBALL := build/$(PKG_DIR).tar.gz
# Whichever bridge `make bridge` produced. The native `target/release` build wins
# when present (that is what `bridge` does when `cargo.exe` is available), so a
# stale leftover cross-build cannot be packaged by mistake. Recursive (`=`, not
# `:=`) so it is evaluated after the prerequisites have actually built it.
BRIDGE_EXE = $(firstword $(wildcard target/release/WSLWebAuthnBridge.exe target/$(GNU_TARGET)/release/WSLWebAuthnBridge.exe))

# A Debian version may not contain '-', so a pre-release VERSION (0.2.0-rc1) maps
# to 0.2.0~rc1, the same mapping release.yaml applies.
DEB_VERSION := $(shell printf '%s' '$(VERSION)' | tr '-' '~')
# The .deb's own architecture label and the multiarch security-directory triplet,
# derived from the same single ARCH input the tarball name uses.
DEB_ARCH_LABEL := $(if $(filter x86_64,$(ARCH)),amd64,arm64)
PAM_TRIPLET := $(if $(filter x86_64,$(ARCH)),x86_64-linux-gnu,aarch64-linux-gnu)
DEB_FILE := build/deb/wsl-webauthn-pam_$(DEB_VERSION)_$(DEB_ARCH_LABEL).deb

# nfpm packs the .deb (and, later, rpm/apk/arch): a single static Go binary. It is
# fetched and checksum-verified by the same pinned helper CI uses.
NFPM ?= $(shell command -v nfpm 2>/dev/null || echo "$(HOME)/.local/bin/nfpm")

# actionlint is not packaged everywhere; fetch a pinned release into ~/.local/bin.
# The tarball is verified against a per-(os, arch) SHA-256 below, taken from the
# upstream `actionlint_<ver>_checksums.txt`. Bump both the version and the
# matching hashes together.
ACTIONLINT_VERSION ?= 1.7.12
ACTIONLINT ?= $(HOME)/.local/bin/actionlint

WORKFLOWS := .github/workflows/ci.yaml .github/workflows/release.yaml .github/workflows/pages.yaml

.PHONY: all bridge test check fmt clippy deny machete pam-profile doc-invariants crlf lint-actions bootstrap shellcheck release deb clean site site-serve site-check

# Default: Linux module + CLI (linked against libpam0g-dev) and the Windows exe.
all:
	$(CARGO) build --release --locked -p wsl-webauthn-pam -p wsl-webauthn-cli
	$(MAKE) bridge

# Build WSLWebAuthnBridge.exe. Native cargo.exe first, GNU cross target second.
bridge:
	@if [ -z "$(ARCH)" ]; then \
		echo ">> unsupported host arch '$(HOST_ARCH)' (expected x86_64/amd64/aarch64/arm64)" >&2; \
		exit 1; \
	fi
	@if command -v cargo.exe >/dev/null 2>&1; then \
		echo ">> building bridge with cargo.exe (native MSVC)"; \
		cargo.exe build --release --locked -p wsl-webauthn-bridge; \
	else \
		echo ">> cargo.exe not found; cross-compiling with $(GNU_TARGET)"; \
		$(CARGO) build --release --locked -p wsl-webauthn-bridge --target $(GNU_TARGET); \
	fi

# Tests opt into the module's in-process audit recorder (a runtime switch, not a cargo
# feature) so their synthetic auth lines never reach the real journal. Production never
# calls the switch, so the shipped cdylib always compiles and uses the syslog path.
test:
	$(CARGO) test --workspace --locked

# Local pre-flight: fast local subset of the CI gate (see
# .github/workflows/ci.yaml for the full set), best-effort for tools not installed.
check: fmt clippy test crlf deny machete pam-profile doc-invariants shellcheck bootstrap
	@echo ">> check complete"

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

deny:
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo-deny check; \
	else \
		echo ">> cargo-deny not installed; skipping (cargo install cargo-deny)"; \
	fi

machete:
	@if command -v cargo-machete >/dev/null 2>&1; then \
		cargo-machete; \
	else \
		echo ">> cargo-machete not installed; skipping (cargo install cargo-machete)"; \
	fi

pam-profile:
	python3 .github/scripts/check-pam-profile.py --self-test
	python3 .github/scripts/check-pam-profile.py --profile pam-config

doc-invariants:
	python3 .github/scripts/check-doc-invariants.py --self-test
	python3 .github/scripts/check-doc-invariants.py

# Lint every shell script.
shellcheck:
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -s sh bootstrap.sh scripts/get-zola.sh scripts/test-bootstrap.sh \
			crates/wsl-webauthn-pam/tests/c_host/provision_and_drive.sh \
			.github/scripts/build-glibc-floor.sh \
			.github/scripts/check-glibc-floor.sh \
			.github/scripts/build-deb.sh \
			.github/scripts/check-deb-layout.sh \
			.github/scripts/build-apt-repo.sh \
			.github/scripts/collect-debs.sh \
			.github/scripts/publish-pages.sh \
			.github/scripts/install-nfpm.sh \
			packaging/debian/postinst \
			packaging/debian/prerm \
			packaging/debian/postrm; \
		shellcheck -s bash spike/build_testrp.sh; \
	else \
		echo ">> shellcheck not installed; skipping (apt-get install shellcheck)"; \
	fi

# Hermetic bootstrap.sh tests: no network, no privileges, whole-PATH shims.
bootstrap:
	sh scripts/test-bootstrap.sh

# No tracked text file may contain CR: a CRLF committed into bootstrap.sh or
# pam-config breaks them on Windows checkouts (autocrlf). `git grep -I` skips
# binaries; the pattern is a literal CR built portably (dash has no $'…').
crlf:
	@if git grep -I -l "$$(printf '\r')" -- . ; then \
		echo ">> CR (CRLF) found in tracked text files above" >&2; \
		exit 1; \
	fi
	@echo ">> no CR in tracked text files"

# Lint the workflow YAML with a pinned actionlint, downloading it if needed.
lint-actions: $(ACTIONLINT)
	$(ACTIONLINT) -color $(WORKFLOWS)

$(ACTIONLINT):
	@mkdir -p $(HOME)/.local/bin
	@set -eu; \
	  case "$$(uname -s)" in Darwin) os=darwin;; *) os=linux;; esac; \
	  case "$$(uname -m)" in x86_64|amd64) a=amd64;; aarch64|arm64) a=arm64;; *) echo ">> unsupported arch $$(uname -m) for actionlint" >&2; exit 1;; esac; \
	  url="https://github.com/rhysd/actionlint/releases/download/v$(ACTIONLINT_VERSION)/actionlint_$(ACTIONLINT_VERSION)_$${os}_$${a}.tar.gz"; \
	  echo ">> downloading actionlint v$(ACTIONLINT_VERSION) ($${os}/$${a})"; \
	  tmp=$$(mktemp -d); \
	  curl -fsSL "$$url" -o "$$tmp/al.tgz"; \
	  echo ">> verifying actionlint v$(ACTIONLINT_VERSION) ($${os}/$${a}) SHA-256"; \
	  case "$(ACTIONLINT_VERSION)/$${os}/$${a}" in \
	    1.7.12/darwin/amd64) expected=5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644;; \
	    1.7.12/darwin/arm64) expected=aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f;; \
	    1.7.12/linux/amd64)  expected=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8;; \
	    1.7.12/linux/arm64)  expected=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6;; \
	    *) echo ">> no pinned SHA-256 for actionlint $(ACTIONLINT_VERSION) ($${os}/$${a}); refusing to install unverified" >&2; exit 1;; \
	  esac; \
	  actual=$$(sha256sum "$$tmp/al.tgz" | awk '{print $$1}'); \
	  [ "$$actual" = "$$expected" ] || { echo ">> actionlint SHA-256 mismatch: got $$actual, want $$expected" >&2; exit 1; }; \
	  tar -xzf "$$tmp/al.tgz" -C "$$tmp" actionlint; \
	  mv "$$tmp/actionlint" "$(ACTIONLINT)"; \
	  rm -rf "$$tmp"; \
	  "$(ACTIONLINT)" --version

# Assemble the per-arch tarball + top-level SHA256SUMS: the tarball root is the
# single `wsl-webauthn-pam-<version>-<arch>/` directory and SHA256SUMS covers the
# tarballs. `make all` has already built both the Linux module/CLI and the bridge.
release: all
	@if [ -z "$(ARCH)" ]; then \
		echo ">> unsupported host arch '$(HOST_ARCH)' (expected x86_64/amd64/aarch64/arm64)" >&2; \
		exit 1; \
	fi
	@rm -rf $(STAGE_DIR) $(TARBALL)
	@mkdir -p $(STAGE_DIR)
	cp target/release/libpam_wsl_webauthn.so $(STAGE_DIR)/pam_wsl_webauthn.so
	@if [ -f target/$(GNU_TARGET)/release/WSLWebAuthnBridge.exe ]; then \
		cp target/$(GNU_TARGET)/release/WSLWebAuthnBridge.exe $(STAGE_DIR)/; \
	elif [ -f target/release/WSLWebAuthnBridge.exe ]; then \
		cp target/release/WSLWebAuthnBridge.exe $(STAGE_DIR)/; \
	else \
		echo ">> WSLWebAuthnBridge.exe not found; run 'make bridge' first" >&2; exit 1; \
	fi
	cp target/release/wsl-webauthn-pam bootstrap.sh pam-config README.md $(STAGE_DIR)/
	tar -czf $(TARBALL) -C build $(PKG_DIR)
	cd build && sha256sum $(PKG_DIR).tar.gz > SHA256SUMS
	cp bootstrap.sh build/bootstrap.sh
	@echo ">> release assembled: $(TARBALL)"
	@echo ">> checksums:          build/SHA256SUMS"
	@tar -tzf $(TARBALL) | head -1

# Build the Debian/Ubuntu package from the host-built binaries. This uses the
# host's glibc, not the release floor: the *released* .deb is assembled in the
# glibc-2.31 container by release.yaml. Use this to inspect the package layout.
deb: all $(NFPM)
	@if [ -z "$(ARCH)" ]; then \
		echo ">> unsupported host arch '$(HOST_ARCH)' (expected x86_64/amd64/aarch64/arm64)" >&2; \
		exit 1; \
	fi
	@if [ -z "$(BRIDGE_EXE)" ]; then \
		echo ">> WSLWebAuthnBridge.exe not found; run 'make bridge' first" >&2; exit 1; \
	fi
	@mkdir -p build/deb
	sh .github/scripts/build-deb.sh $(ARCH) $(DEB_VERSION) target/release $(BRIDGE_EXE) build/deb
	sh .github/scripts/check-deb-layout.sh $(DEB_FILE) $(PAM_TRIPLET)
	@echo ">> deb: $(DEB_FILE)"

$(NFPM):
	sh .github/scripts/install-nfpm.sh "$(dir $(NFPM))"

clean:
	$(CARGO) clean
	rm -rf build

# GitHub Pages site (Zola, pinned by scripts/get-zola.sh). The version stamp is
# read from [workspace.package] at build time and exposed to templates through
# SITE_VERSION, so no template hard-codes a release number.
site:
	@version=$$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | head -1); \
	if [ -z "$$version" ]; then \
		echo ">> could not read [workspace.package] version from Cargo.toml" >&2; exit 1; \
	fi; \
	zola=$$(sh scripts/get-zola.sh) || exit 1; \
	SITE_VERSION="$$version" "$$zola" --root web build

# Local preview on a non-default port (Zola's default is 1111). Override
# `SITE_PORT` to run a second preview beside the default one.
SITE_PORT ?= 8899
site-serve:
	@version=$$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | head -1); \
	if [ -z "$$version" ]; then \
		echo ">> could not read [workspace.package] version from Cargo.toml" >&2; exit 1; \
	fi; \
	zola=$$(sh scripts/get-zola.sh) || exit 1; \
	SITE_VERSION="$$version" "$$zola" --root web serve --interface 127.0.0.1 --port $(SITE_PORT)

# Check the built tree: internal links, anchors, the seven docs pages, and the
# apt-repository namespace collisions (.github/scripts/check-site-links.py).
site-check:
	python3 .github/scripts/check-site-links.py web/public
