# Windows WebAuthn spike harness

Spike-only tooling for running the real `WSLWebAuthnBridge.exe` on a Windows host
(WSL2 + TPM + Windows Hello). It is not product code and is not part of the Cargo
workspace. Findings are in [`../SPIKE.md`](../SPIKE.md).

## Requirements

- `cargo` + `x86_64-pc-windows-gnu` target, `x86_64-w64-mingw32-gcc`;
- Python 3 with `cryptography` (ECDSA/RSA verification only);
- WSL interop enabled; the bridge built with
  `cargo build --release -p wsl-webauthn-bridge --target x86_64-pc-windows-gnu --locked`.

## Usage

```sh
python3 spike/harness.py --help
```

> **Safety:** enrollment and assertion raise Windows Hello UI on the user's
> screen. Run one at a time and say which prompt is coming. Every invocation is
> deadline-bounded so a hung prompt cannot wedge the run.

## Local vectors

`tests/vectors/local/` is git-ignored: it contains machine identifiers
(attestation material, credential IDs, account-linked keys). Nothing captured
there is committed; only the `.gitignore` entry is.

A captured vector embeds the RP ID it was made with, so regenerate it after any
change to the pinned `RP_ID`; its enrollment `rpIdHash` will no longer match and
`spike/harness.py verify` rejects the pair.
