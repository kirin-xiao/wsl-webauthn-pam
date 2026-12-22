# Contributing

This is authentication infrastructure, so correctness and fail-closed behavior
matter more than speed.

- Canonical repository: <https://github.com/kirin-xiao/wsl-webauthn-pam>
- Security issues: report privately, see [SECURITY.md](SECURITY.md).

## Development setup

- **Rust:** install via rustup; `rust-toolchain.toml` selects the stable
  toolchain and `Cargo.toml` declares the MSRV.
- **PAM headers:** `sudo apt-get install -y libpam0g-dev` (Debian/Ubuntu).
- **Fuzzing:** needs nightly. Export `RUSTUP_TOOLCHAIN` for the whole invocation
  so cargo-fuzz and its child `cargo` use the same nightly:

  ```sh
  rustup toolchain install nightly-2026-09-30
  export RUSTUP_TOOLCHAIN=nightly-2026-09-30
  cargo install cargo-fuzz --version 0.13.2 --locked
  cd fuzz && cargo fuzz run assertion
  ```

## Gates

Run `make check` before opening a pull request. It is best-effort for missing
optional tools and omits `site-check` and CI-only jobs; `.github/workflows/ci.yaml`
is authoritative.

- Keep the code `unsafe`-free where practical; new `unsafe` needs a `// SAFETY:`
  justification enforced in review.

## Releases

To bump the version, update `[workspace.package] version` in `Cargo.toml`,
refresh `Cargo.lock` (`cargo metadata`), add a `CHANGELOG.md` entry, update the
supported-versions table in `SECURITY.md`, and update release-version tokens
under `web/content/`. `make site-check` checks version drift.

Tool pins: `nfpm` 2.48.0 in `.github/scripts/install-nfpm.sh`; `actionlint`
1.7.12 and its per-arch SHA-256s in `Makefile` (bump version and hashes together).

### First-time repository setup

One-off, from a checkout with an authenticated `gh` (replace `OWNER/REPO`):

```sh
# 1. A dedicated signing key, in a throwaway keyring. ed25519 verifies on every
#    supported apt (Ubuntu 20.04+ / Debian 11+). Never commit the private key.
export GNUPGHOME=$(mktemp -d); chmod 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    "wsl-webauthn-pam apt signing <you@example.com>" ed25519 sign 2y
FPR=$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/{print $10; exit}')

# 2. Environment + secret, scoped to the github-pages environment (read by the
#    release apt-repo job and the manual Pages deploy). Add required reviewers to
#    github-pages to gate deploys behind approval.
gh api --method PUT /repos/OWNER/REPO/environments/github-pages
gpg --batch --pinentry-mode loopback --passphrase '' --armor --export-secret-keys "$FPR" \
  | gh secret set APT_GPG_PRIVATE_KEY --env github-pages -R OWNER/REPO

# 3. Pages from Actions, and allow the release tag to deploy. Enabling Pages
#    pins the github-pages environment's deployment policy to the default
#    branch, so a tag push is rejected ("Tag vX.Y.Z is not allowed to deploy to
#    github-pages") until the tag pattern is allowed too.
gh api --method POST /repos/OWNER/REPO/pages -f build_type=workflow
gh api --method POST /repos/OWNER/REPO/environments/github-pages/deployment-branch-policies \
    -f name='v*' -f type=tag

# 4. Publish the fingerprint and expiry from step 1 in SECURITY.md and on the
#    site's install page (web/content/docs/install.md).
```

Install the Renovate GitHub App on the repository; its config is
`.github/renovate.json`.

## Pull requests

- Use **Conventional Commits** (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`,
  `ci:`, `chore:`).
- Keep changes focused and explain the *why* in the description; call out any
  change to the security model or the PAM mapping table.
- Update documentation (`web/content/docs/`, `SECURITY.md`, `CHANGELOG.md`) when
  user behavior or the threat model changes. `SECURITY.md` is the canonical
  threat model; the site's security page is a summary that links to it.
  `web/public/` is generated and git-ignored; run `make site && make site-check`
  for docs changes.
- By contributing you agree your contributions are licensed under the
  [MIT License](LICENSE).
