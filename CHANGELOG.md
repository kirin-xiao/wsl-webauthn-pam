# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

Hardening pass over the whole workspace. Nothing here changes the wire format, the
credential record schema, or the CLI surface; the fixes close gaps between documented
invariants and their enforcement, and the PAM/store changes are defence in depth rather
than responses to an exploitable flaw (the store and `pam.d` paths are root-owned, so the
paths they close already required root to abuse).

### Added

- A documentation site at the GitHub Pages root, built from `web/` (Zola,
  pinned by `scripts/get-zola.sh`) with `make site`, previewed with
  `make site-serve`, and link-checked with `make site-check`. It also owns
  `/index.html` and `/docs/` alongside the signed apt repository, so the site and
  the repository cannot disagree about what a user can install.
- The site's reader-facing pieces: the landing page and seven docs pages, a
  generated "On this page" table of contents (a plain nav on wide screens, a
  closed `<details>` on narrow ones), copy buttons for fenced code blocks and
  terminal transcripts, a styled 404, `/sitemap.xml` and `/robots.txt`,
  per-page "Edit this page" links, and keyboard access to wide tables (an
  overflowing table becomes a named, focusable region; one that fits adds no
  tab stop).
- A `site` CI job that builds the site exactly as the publish path does and runs
  `.github/scripts/check-site-links.py` on every pull request — internal links
  and `#fragments`, the seven docs pages, apt-path collisions, the published
  security page's link to `SECURITY.md`, and
  release-version drift against `Cargo.toml` — plus
  `.github/workflows/pages.yaml`, a manual `workflow_dispatch` publish that
  redeploys the site and the repository from the selected ref through the
  `github-pages` environment without cutting a release. `release.yaml` deploys
  the same tree from the same script, so the two cannot drift.
- A Renovate configuration (`.github/renovate.json`) that refreshes both
  lockfiles and proposes updates daily, groups the RustCrypto crates, keeps
  GitHub Actions pinned to digests, and auto-merges only non-major cargo updates
  after CI. It ignores the intentionally-floating Rust toolchain and runner
  image labels. OSV alerts cover direct RustSec advisories; the nightly
  `cargo-deny` job remains the backstop.

### Fixed

- The held-descriptor exec test no longer flakes on Linux `ETXTBSY` when a sibling
  parallel test's brief `fork` inherits a just-written script's descriptor before
  its `exec`; the test (and the test-only runner spawn seam) retries that transient
  error with a bounded deadline.
- The glibc-floor build and `.deb` install-smoke CI steps retry Docker Hub pulls
  with bounded backoff, so a transient shared-runner HTTP 429 does not turn the
  packaging gate red before the container starts.
- `--help` lists `bridge-integrity`, which the CLI has always emitted when the
  bridge no longer matches its enrollment-time pin. The usage test now compares
  the documented list against the token constants the error mapping actually
  uses (one list generates both), so a token cannot be emitted while staying
  undocumented, and the rendering order is checked too.
- The Pages/release collection step no longer swallows a failed
  `gh release download`. `.github/scripts/collect-debs.sh` fails the job, naming
  the tag, if a release that advertises a `.deb` cannot deliver it, so a
  published pool cannot silently lose a historical version; releases that
  predate packaging are reported and skipped.
- `pam_wsl_webauthn.so` no longer replaces the host process's panic hook. It saves the
  host's hook, logs only panics raised inside its own guarded call to `LOG_AUTHPRIV`, and
  delegates everything else, so a panic elsewhere in sshd/sudo is no longer mislabelled as
  this module's and the host keeps its own diagnostics. The module is linked
  `DF_1_NODELETE`: the hook closure lives in its text, and a host `dlclose` followed by a
  panic would otherwise call an unmapped vtable.
- The store installs records with `renameat`/`linkat` relative to the held,
  identity-checked `credentials` descriptor instead of re-resolving absolute paths,
  closing the directory-swap window two comments claimed was already closed. A failed
  temp-file cleanup no longer turns a successful install into a reported failure, and
  `Store::remove` re-checks the opened directory's `(dev, ino)`.
- Records are validated as the PAM module reads them: `bridge_sha256` must be a
  64-character lowercase hex digest, and `attestation.leaf_sha256` is checked when
  present. An empty `bridge_sha256` previously passed store validation but could never
  authenticate, and an uppercase digest was accepted by both sides despite being outside
  the documented format.
- The installer refuses a symlinked `/etc/pam.d` instead of rewriting through it, and
  treats only `NotFound` as "absent" during legacy detection, module discovery, and the
  post-uninstall PAM scan. Previously `EACCES`/`EIO`/`ELOOP` could silently skip a
  migration or hide a leftover reference, and uninstall could print success while the
  module remained installed. A failed `waitpid` no longer leaves an unreaped helper.
- The CLI reports entropy failures as ordinary errors instead of unwinding, and refuses a
  pre-epoch clock instead of recording `enrolled_at` as `1970-01-01T00:00:00Z`.
- `WSLWebAuthnBridge.exe` reports a Rust-side panic during dispatch as an in-band
  `{"op":"*","ok":false,"error":"internal"}` frame, matching the documented contract.
- The verifier compares the public `rpIdHash` with plain equality. The hand-rolled
  constant-time helper it replaced protected nothing: no secret is compared on the Linux
  side, and the signature check is constant-time inside the curve implementation.

### Changed

- `fuzz/` is now a member of the root Cargo workspace instead of a separate
  nested workspace. It shares the root `Cargo.lock` and `[workspace.dependencies]`
  (`p256`, `ciborium`, `sha2` now inherit), and `fuzz/Cargo.lock` is removed so a
  root dependency update (including Renovate's) cannot leave the fuzz job's
  locked fetch stale. cargo-fuzz 0.13.2 supports this non-separate layout, and the
  stable/MSRV workspace checks include the fuzz crate. `deny.toml` allows the
  LLVM `NCSA` license carried by the now-in-graph `libfuzzer-sys`.
- Dependencies refreshed: `x509-cert 0.3.2`, `softprops/action-gh-release v3.0.6`,
  and current compatible lockfile patches in the shared `Cargo.lock`
  (`cpufeatures 0.3.2`, `hybrid-array 0.4.16`, `autocfg 1.5.2`, `cc 1.14.0`,
  `find-msvc-tools 0.1.18`, `jobserver 0.1.36`, `indexmap 2.15.0`,
  `toml_edit 0.25.22`, plus the fuzz workspace's `libfuzzer-sys 0.4.13`,
  `arbitrary 1.5.0`, and `shlex 2.0.1`).
- The README is a short entry point — what the project is, the one-command
  install, the two-dialog enrollment warning, and links — instead of restating
  the install, usage, packaging, and troubleshooting material that now lives on
  the site.
- The formal threat model lives in `SECURITY.md` at the repository root,
  together with the reporting policy; the site's security page
  (`web/content/docs/security.md`) is a short plain-language summary that links
  to it. `.github/scripts/check-doc-invariants.py` reads `SECURITY.md` and its
  `<!-- INVARIANT: … -->` markers, so the documented invariants stay executable.
- Dependencies moved to the current RustCrypto generation: `p256 0.14`, `ecdsa 0.17`,
  `rsa 0.10`, `x509-cert 0.3`, `der 0.8`, `const-oid 0.10`, `sha2 0.11`, plus
  `ed25519-dalek 3`, `rand 0.10`, `base64 0.23`, and the current minor releases of the
  rest. `crypto-bigint` is now `0.7.11`, above the RUSTSEC-2026-0387 patch floor, and
  `rsa 0.10` no longer pulls `num-bigint-dig`, which clears RUSTSEC-2023-0071; the
  `deny.toml` advisory ignore list is now empty. No MSRV change (still 1.88).
- Lockfiles refreshed to the current patch releases. `curve25519-dalek 5.1.0` clears
  RUSTSEC-2026-0620 (the AVX-512 scalar-multiplication bug that `deny.toml` denied);
  `sha2`, `x509-cert`, `rand`, `anyhow`, and the rest move up a patch release. `toml`
  moves from `0.9` to `1.2`, which drops the duplicate `winnow 0.7` from the graph, so
  `deny.toml` now skips only the build-time `syn 2`/`syn 3` split. No MSRV change
  (still 1.88).
- `serde_json 1.0.157` clears RUSTSEC-2026-0649 (`RawValue` deserialization from a map
  skipped JSON validation) and RUSTSEC-2026-0650 (stack overflow parsing an untrusted
  `Value`); the workspace requirement now pins the patched floor.
- The Pages deployment actions move to `upload-pages-artifact 5` and `deploy-pages 5`.
  The uploader now excludes dotfiles by default, so both deploy paths pass
  `include-hidden-files: true` to keep the published `.nojekyll`.
- The `cargo-deny` job denies `unnecessary-skip`, so a stale `deny.toml` skip fails
  instead of warning.
- The bridge declares `wsl-webauthn-protocol` and `serde_json` for the Windows and
  test builds only, matching the `cfg(any(windows, test))` modules; the Linux stub
  build no longer reports cargo's `unused_dependencies` warning.
- `protocol::OkFlag` is public with a private field, so `Response`'s variants are nameable
  and the crate-wide `#![allow(private_interfaces)]` is gone, while a contradictory `ok`
  still cannot be constructed outside the crate.
- A shared strict `protocol::hex32_encode`/`hex32_decode` replaces three hand-rolled hex
  codecs; uppercase is rejected everywhere, matching what every writer emits.
- `encode_frame` rejects a payload larger than `u32::MAX` rather than truncating the
  length prefix.
- `Store::record_path` documents and asserts its username precondition; the PAM
  `cstr_to_str` helper returns an owned `String` instead of an unbounded borrow.
- The bridge's `wide_ptr_to_string` safety contract now states the readable-extent
  obligation it actually relies on.

### Removed

- A dead serialization fallback in `build_client_data` and an unused-import `allow` in the
  PAM logic module.

## 0.2.0 — 2026-10-17

Package distribution. The Linux module and CLI are now built against a declared
glibc floor and shipped as Debian/Ubuntu packages from a signed apt repository,
alongside the existing tarball and `bootstrap.sh` install paths.

### Added

- Debian/Ubuntu packages (`wsl-webauthn-pam_<version>_{amd64,arm64}.deb`), built
  from the release binaries by `nfpm` from `packaging/nfpm.yaml`: the PAM module
  in the multiarch security directory, the CLI at `/usr/bin`, the
  `pam-auth-update` profile (left disabled), and the Windows bridge staged under
  `/usr/lib/wsl-webauthn-pam/` for the installer's `--artifact-dir`. The
  `postinst` registers the profile and never enrolls.
- A GPG-signed apt repository (`Release`/`InRelease` plus a published keyring)
  deployed to GitHub Pages by the `apt-repo` release job, rebuilt from every
  released `.deb` on each run. `make deb` builds the package locally.
- SLSA build-provenance attestation now also covers the `.deb` files, and
  `SHA256SUMS` includes them.
- A `package` CI job that reproduces the glibc-floor build, asserts the floor,
  builds the `.deb`, and install-tests it in Debian 12 and Ubuntu 22.04
  containers (`wsl-webauthn-pam verify` must pass).

### Changed

- The released Linux module and CLI are compiled against a declared **glibc 2.31**
  floor (in an Ubuntu 20.04 container) instead of the runner's glibc, and a CI
  gate fails the release if a dependency raises the floor. The tarball and the
  `.deb` now load on Debian 11+, Ubuntu 20.04+, and RHEL/Rocky/Alma 9.
- Version bumped to 0.2.0.

## 0.1.0 — 2026-10-02

Initial release: authenticate `sudo`/`su` on WSL via the Windows Hello WebAuthn
platform authenticator, with all cryptographic verification performed on the
Linux side.

### Added

- Assertion verification for ES256, RS256, and EdDSA; `tpm` and `packed`/AttCA
  attestation verification chained to the pinned Microsoft TPM Root CA 2014;
  policy-gated self/`none`.
- `pam_wsl_webauthn.so`: a PAM module with a fully fail-closed result mapping,
  panic containment, a bridge SHA-256 pin, and a `pam_conv` action-cue notice
  (emitted under `PAM_SILENT` when a terminal is attached, silenceable with `quiet`).
- `wsl-webauthn-pam` CLI: `enroll` (with double-enroll retry and
  `--allow-unattested`), `unregister`, `probe`, `status`, `verify`, and
  `install`/`uninstall` with legacy WSL-Hello-sudo migration.
- Root-owned credential store and TOML config parsing, with symlink-hardened,
  size-capped reads and atomic writes.
- WSL interop runner with bounded IO, a deadline, `SIGKILL` +
  best-effort `taskkill.exe` escalation, and a fast-fail interop pre-flight.
- `WSLWebAuthnBridge.exe`: the Windows ceremony driver over dynamic
  `webauthn.dll` FFI, carrying a `VERSIONINFO` resource (file metadata).
- Packaging and CI: `pam-auth-update` profile (`Default: no`), a `bootstrap.sh`
  one-command installer, `Makefile`, and a release workflow producing
  per-architecture tarballs plus `SHA256SUMS`. `bootstrap.sh` is covered by
  `shellcheck` and by `scripts/test-bootstrap.sh` (hermetic, whole-PATH shims,
  no network), and the release workflow smoke-tests the published release
  assets.
- Docs: README, `SECURITY.md`, `SPIKE.md`, `CONTRIBUTING.md`.

### Changed

- Install is now one command:
  `curl -fsSL .../releases/latest/download/bootstrap.sh | sudo bash`.
  `bootstrap.sh` verifies the release tarball against `SHA256SUMS` (and the
  build-provenance attestation when `gh` is present), then provisions, enrolls,
  and enables the profile. The `install.sh` shim is gone; a release tarball's
  CLI is run directly (`sudo ./wsl-webauthn-pam install`).
- `install` and `enroll` now enable the `pam-auth-update` profile **after** a
  credential is verified, instead of offering a separate, default-off enable
  step. `enroll` gains `--no-enable`. A failed or skipped enrollment leaves the
  profile disabled and prints the exact recovery commands.
- `enroll` and `install` now print only actionable status by default. A new
  `-v`/`--verbose` flag adds the resolved config and per-step provisioning detail
  that used to print unconditionally, and `--quiet`/`-q` suppresses all non-error
  status for scripted use. The two flags are mutually exclusive, are accepted only
  by `enroll`/`install`, and never change stable error tokens or exit codes.
  `probe`/`status`/`verify` and `--dry-run` output is unchanged.
- The pinned RP ID is now `wsl-webauthn-pam` (the personal `io.github.kirin-xiao`
  segment is dropped from the `Passkey for …` line the Windows dialog shows).
  The `rpIdHash` therefore changes: **existing users must re-enroll**, and the old
  Windows credential cannot be deleted (it is orphaned).
- `WSLWebAuthnBridge.exe` now carries a `VERSIONINFO` resource, so its bytes (and thus
  the SHA-256 recorded at enrollment) change; upgrading in place without re-enrolling
  fails the bridge pin. Re-enrolling re-pins the new binary.
- The `pam_conv` notice is emitted during `sudo` (which authenticates with
  `PAM_SILENT`) when a controlling terminal is present, and suppressed for scripted
  callers or with the `quiet` module argument.
- The PAM module now advances the stored signature counter after a successful assertion
  from a counter-maintaining authenticator, so WebAuthn §7.2 clone detection compares
  against the last seen count instead of the enrollment-time count. The conditional
  write cannot resurrect an `unregister`ed record or clobber a newer enrollment, is
  skipped for constant-zero authenticators (the common case), and can never fail an
  authentication.

### Fixed

- `enroll`/auth no longer look hung while the Windows Hello dialog is open: the CLI
  announces the PIN prompt and the module logs ceremony progress, and the bridge
  best-effort tries to foreground the dialog (falling back to a taskbar flash) so a user
  who sees the prompt is less likely to type the PIN into the shell.
- `bootstrap.sh` runs the installer directly when it is already root, instead of nesting
  `sudo`, so the invoking user (not `root`) is enrolled; it also no longer re-points its
  own stdin, which silently truncated the script under `curl | bash`.
