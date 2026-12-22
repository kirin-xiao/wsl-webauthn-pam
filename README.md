# wsl-webauthn-pam

[![CI](https://github.com/kirin-xiao/wsl-webauthn-pam/actions/workflows/ci.yaml/badge.svg)](https://github.com/kirin-xiao/wsl-webauthn-pam/actions/workflows/ci.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust&logoColor=white)](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/)
[![Windows 10 1903+ · WSL2](https://img.shields.io/badge/Windows-10%20build%201903%2B%20%C2%B7%20WSL2-0078D6?logo=windows&logoColor=white)](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/#requirements)

**Passwordless `sudo` and `su` inside WSL2, authenticated with Windows
Hello.**

## Install

See the [install page](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/).

A new `WSLWebAuthnBridge.exe` no longer matches the hash pinned at enrollment;
re-enroll with `sudo wsl-webauthn-pam enroll --replace`.

## Documentation

<https://kirin-xiao.github.io/wsl-webauthn-pam/docs/>

## Development

Run `make check`; see [CONTRIBUTING.md](CONTRIBUTING.md) for setup and CI gates. Releases are on the
[releases page](https://github.com/kirin-xiao/wsl-webauthn-pam/releases).
Security issues: report privately, see [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
