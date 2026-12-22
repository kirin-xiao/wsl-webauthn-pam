# Security Policy

`wsl-webauthn-pam` is authentication infrastructure: a Linux PAM module plus a
Windows bridge that authenticates `sudo`/`su` via the Windows Hello WebAuthn
platform authenticator.

**Canonical repository:** <https://github.com/kirin-xiao/wsl-webauthn-pam>

## Supported versions

Security fixes land on the latest release (**0.2.0**);
`wsl-webauthn-pam --version` prints what is installed.

| Version | Supported |
|---|---|
| 0.2.x (latest release) | yes |
| 0.1.x and earlier | no — upgrade first |

Upgrading in place changes the bridge `.exe` bytes, so the recorded bridge pin
no longer matches: re-enroll with `sudo wsl-webauthn-pam enroll --replace` after
an upgrade (see [the install page](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/)).

## Reporting a vulnerability

Please **do not** open a public issue for a suspected vulnerability. Use GitHub's private vulnerability reporting on this repository:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub Security Advisories).
3. Include: affected version/commit, the component (verifier / PAM module / bridge / store / installer), a description, and a minimal reproduction.

## Disclosure process

We will acknowledge the report and coordinate a fix and disclosure. Please allow
reasonable time before public disclosure. There is no bug-bounty program.

- We confirm the report against a supported version.
- The fix ships in a release; the advisory names the affected versions and any
  workaround.
- If the report is out of scope — a compromised Windows session, a compromised
  Linux root, a compromised TPM, or a stolen release/signing key — we say so and
  point at the relevant section of the threat model instead of treating it as a
  vulnerability.

## Release signing key

The apt repository is signed by the ed25519 key
`AE1D A898 2786 7B0D 7415 BBEE 5834 B868 04A5 D3AF`, which expires 2028-10-16.
Verify a fetched keyring before trusting it:

```sh
gpg --show-keys --with-fingerprint /etc/apt/keyrings/wsl-webauthn-pam.gpg
```

The keyring is served from the same origin as the repository, so a first
install is trust-on-first-use; comparing it against this fingerprint closes
that gap.

---

## Threat model

> [!IMPORTANT]
> **The module is not a privilege boundary against the Windows session.** WSL
> places no privilege boundary between that session and Linux root, so no design
> inside WSL can create one; what the cryptography buys is a boundary against an
> attacker who can reach Linux but not Windows execution.

The Windows bridge (`WSLWebAuthnBridge.exe`) loads `webauthn.dll`, runs the
ceremony, and relays bytes; it makes no security decision and holds no trust.
Every cryptographic and policy decision is made by the root-owned Linux side in
the pure-Rust verifier and the PAM module. A compromised bridge can only fail,
stall, or attempt consent phishing — it cannot forge an accepted assertion.

### Attacker capabilities

#### 1. Local Linux user (unprivileged)

*CAN:* attempt `sudo`/`su` and try to satisfy the Hello ceremony; supply a
malformed or hostile credential record if it could write one — but the store is
root-owned (`0700` dir, `0600` files) and any ownership/mode mismatch, symlink,
or file swap makes `Store::load` fail closed
(`StoreError::{BadOwnership, InsecureBase, SymlinkedPath, PathChanged}`); craft assertion bytes
if it can replace the bridge — the pinned SHA-256 rejects a replaced `.exe`
before launch.

*CANNOT:* authenticate without a valid signature from the enrolled credential
over a fresh challenge (`verify_assertion`).

#### 2. Attacker with a compromised Windows session

This attacker already has Linux root via `wsl.exe -u root`, which bypasses PAM,
`sudo`, and `su`; WSL interop is bidirectional, so hardening is moot against
this attacker. *CAN:* initiate ceremonies (subject to Windows user verification)
and thus attempt **consent phishing**; replace the bridge executable on DrvFs.

For an attacker that cannot reach WSL interop — Linux-local code execution with
no path to Windows processes, or remote Linux RCE without Windows execution:

- **Cannot forge an assertion for an enrolled credential.** The signature is
  verified on the Linux side against the enrolled public key over a
  Linux-minted challenge; a replaced bridge has no private key. The bridge pin
  also refuses to launch a changed `.exe`; there is no module argument that disables it.
  <!-- INVARIANT: PAM-BRIDGE-PIN-FAIL-CLOSED -->
- **Cannot raise privilege without a fully verified assertion.** A successful
  ceremony is checked against `rpIdHash`, UP/UV, the enrolled credential id, and
  the signature.
- **Cannot enroll an unattested/self-attested key under the default policy.**
  Strict attestation chains to the pinned Microsoft TPM root and requires a
  Windows Hello AAGUID; an unattested key is refused after the double-enroll retry.

#### 3. Malicious bridge executable

*CAN:* return `ok:false`, malformed framing, an oversized/truncated frame, or
wrong bytes for `authenticatorData`/`signature`/`credential_id`; stall or report a
fabricated `not_available`/`busy`/etc. to deny service.

*CANNOT:* produce a response the verifier accepts without a genuine signature
from the enrolled credential — echo mismatch, credential-id mismatch, malformed
base64, any `VerifyError`, and out-of-range/oversized values all fail closed to
`PAM_AUTH_ERR` or `PAM_AUTHINFO_UNAVAIL`
(`crates/wsl-webauthn-pam/src/lib.rs` mapping table;
`crates/wsl-webauthn-runner/src/lib.rs` bounded read loop).
<!-- INVARIANT: RUNNER-BOUNDED-READ -->
<!-- INVARIANT: RUNNER-EXACTLY-ONE-FRAME, RUNNER-TIMEOUT-REAP, RUNNER-SIGPIPE-SAFE, RUNNER-NO-SHELL -->

### Out of scope

- **Compromised Linux root.** Root can rewrite the trust store, the module, and
  sudoers.
- **Compromised Windows session.** It already implies Linux root via
  `wsl.exe -u root`.
- **Compromised TPM / platform.** Platform behavior is trusted as-is.
- **Physical/OS-level attacks on Windows** below the WebAuthn boundary.
- **Compromise of the release pipeline or the apt signing key.** A stolen
  `APT_GPG_PRIVATE_KEY` or a compromised release workflow can distribute a
  malicious package; the mitigations reduce but do not eliminate this.

## Trust anchors

| Anchor | Value / rule | Where |
|---|---|---|
| RP ID | `wsl-webauthn-pam` (compile-time constant) | `crates/wsl-webauthn-protocol/src/lib.rs` (`RP_ID`) |
| Origin | pinned equal to the RP ID (native client, no browser origin) | `crates/wsl-webauthn-protocol/src/lib.rs` (`ORIGIN`) |
| Attestation root | **Microsoft TPM Root Certificate Authority 2014**, SHA-256 `87:0C:7A:35:CE:AB:3D:59:97:9F:2C:6A:52:40:42:D4:04:CB:71:51:80:04:35:09:25:FB:2C:ED:79:A9:99:DA` | `crates/wsl-webauthn-verifier/src/lib.rs` (`MS_TPM_ROOT_2014_SHA256`) |
| AAGUID allow-list | `08987058-cadc-4b81-b6e1-30de50dcbe96` (software TPM), `9ddd1817-af5a-4672-a2b9-3e3dd95000a9` (hardware TPM) | `STRICT_AAGUIDS` |
| Bridge binary | SHA-256 recorded at enrollment, re-checked on every authentication | credential record `bridge_sha256`; runner checks the held descriptor it executes |
| COSE algorithms | `{-7 ES256, -257 RS256, -8 EdDSA}` | `crates/wsl-webauthn-verifier/src/cose.rs` |
| apt signing key | ed25519, fingerprint `AE1D A898 2786 7B0D 7415 BBEE 5834 B868 04A5 D3AF` (published in this file and on the [install page](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/)), signed through 2028-10-16 | CI secret `APT_GPG_PRIVATE_KEY`; `.github/scripts/build-apt-repo.sh` |

<!-- INVARIANT: CHAIN-PINNED-ROOT -->
<!-- INVARIANT: CHAIN-PATHLEN -->

`verify_attestation` always uses the pinned fingerprint; the bundled root
certificate is trusted **only** after its bytes hash to that pin
(`crates/wsl-webauthn-verifier/src/ms_root.rs`). A test-only seam
(`verify_attestation_with_anchor`, under the `test-anchor` feature) substitutes a
synthetic root for tests; only the verifier's own test targets and the fuzz crate
enable `test-anchor` (production builds do not).

### Verified invariants

Each marker maps to an executable test or static anchor in
`.github/scripts/check-doc-invariants.py`.

**Assertion**
- `clientDataJSON`: exact `type` (`webauthn.get`), `challenge` compared on **decoded** bytes, `origin` byte-equal to the pinned constant, valid UTF-8.
  <!-- INVARIANT: ASSERTION-CLIENTDATA-TYPE-EXACT, ASSERTION-CLIENTDATA-CHALLENGE-DECODED, ASSERTION-CLIENTDATA-ORIGIN-PINNED -->
- `authenticatorData`: `rpIdHash == SHA-256(RP_ID)`, **UP = 1**, **UV = 1**, length bounds.
  <!-- INVARIANT: ASSERTION-RPIDHASH, ASSERTION-UP-UV, AUTHDATA-ED-GATES-TRAILING, AUTHDATA-CANONICAL-COSE-FIRST, CBOR-EXACT-NO-TRAILING, CBOR-NO-DUPLICATE-KEYS -->
- Credential id returned == enrolled id.
  <!-- INVARIANT: ASSERTION-CREDENTIAL-ID-BINDING -->
- COSE key: allow-listed `alg`, P-256 uncompressed point-on-curve, RSA `n` in 2048..=4096, Ed25519 `x` 32 bytes.
  <!-- INVARIANT: COSE-ALG-ALLOWLIST, COSE-P256-UNCOMPRESSED-ON-CURVE, COSE-RSA-MODULUS-SIZE, COSE-RSA-EXPONENT, COSE-ED25519-X-LENGTH, COSE-KTY-ALG-CONSISTENCY -->
- Signature: ES256 (DER), RS256 (PKCS#1 v1.5), EdDSA (`verify_strict`) over `authenticatorData ‖ SHA-256(clientDataJSON)`.
  <!-- INVARIANT: ASSERTION-SIGNED-MESSAGE-DEFINITION -->
- CBOR/authData parsing is exact: no trailing bytes, no duplicate keys, canonical COSE key first, and trailing bytes only behind ED.
  <!-- INVARIANT: CBOR-EXACT-NO-TRAILING, CBOR-NO-DUPLICATE-KEYS, AUTHDATA-CANONICAL-COSE-FIRST, AUTHDATA-ED-GATES-TRAILING -->
- **Signature-counter clone signal** per WebAuthn §7.2 step 22: verification rejects `CounterRegression` when either stored or observed count is non-zero and observed ≤ stored (`0/0` is accepted; Windows Hello normally reports zero). After a verified assertion, a strictly higher reported counter is conditionally advanced to the last seen count; the write is skipped if the record changed since load, and a persistence failure is non-fatal.
  <!-- INVARIANT: ASSERTION-COUNTER-POLICY -->

**Attestation**

<!-- INVARIANT: ATTESTATION-ALLOW-UNATTESTED-OPT-IN, TPM-CERTINFO-BINDING, TPM-PUBAREA-KEYBITS, TPM-AIK-EKU-REQUIRED, TPM-AIK-KEYUSAGE-DIGITALSIGNATURE, CHAIN-LEAF-V3-AND-CA-FALSE, CHAIN-PACKED-OU, CHAIN-AAGUID-EXT-MATCH, CHAIN-ATTSTMT-ALG-MATCH, CHAIN-ISSUER-SUBJECT-LINK, CHAIN-VALIDITY-WINDOW -->

- `tpm` (§8.3): `ver == "2.0"`, `certInfo` magic/type, `extraData == H(authData ‖ clientDataHash)`, `name` recomputed from `pubArea`, `pubArea` key (and RSA `keyBits`) matches the credential key, AIK `sig` over `certInfo`, chain to the pinned root; AIK leaf v3, empty Subject, `CA=false`, TCG AIK Extended Key Usage (`2.23.133.8.3`) and a KeyUsage, when present, permitting `digitalSignature`. The TCG SubjectAltName content is not validated (documented gap; Windows Hello's AIK SAN uses a non-standard critical `directoryName` encoding).
- `packed`/AttCA: chain to the pinned root, leaf v3, `CA=false`, `OU="Authenticator Attestation"`, `id-fido-gen-ce-aaguid` matching the authData AAGUID, `attStmt.alg` == leaf key alg.
- AAGUID allow-list: the authData AAGUID must be one of `STRICT_AAGUIDS` on **every** attestation path, checked once before format/policy dispatch, so self and `none` cannot bypass it. Assertions do not enforce an AAGUID allow-list.
  <!-- INVARIANT: AAGUID-ALLOWLIST-EVERY-ATTESTATION-PATH -->
- Self/`none` attestation: admitted **only** under explicit `AttestationPolicy::AllowUnattested`, never a silent fallback. A fully verified `tpm`/`packed` attestation is still recorded `mode: "strict"`, `verified: true` when `--allow-unattested` was passed.

**`attestation.mode` is enrollment-time audit metadata, not an authentication-time policy.** At authentication time the gate is the signature over a fresh challenge under the enrolled public key, together with the RP-ID/origin and bridge-hash pins and root ownership of the record. There is no `strict-only` module argument.

The verifier is `#![forbid(unsafe_code)]` and non-panicking on every parse path.

**Build requirement — unwinding panics.** The PAM module wraps every exported entry point in `catch_unwind`, returning `PAM_ABORT` instead of unwinding across the C ABI; the Windows bridge must fail in-band. Both crates require `panic = "unwind"` and carry a `#[cfg(not(panic = "unwind"))] compile_error!` guard.
<!-- INVARIANT: PAM-BUILD-PANIC-UNWIND -->

**Test seams are inert in production.** `Deps::panic_probe` is a no-op default; the audit sink is chosen at runtime, and the `WSL_WEBAUTHN_TEST_CAPTURE` marker is ignored under `AT_SECURE`.

**Panic diagnostics never reach the user, and never outlive the module.** The module chains to the host's panic hook and is linked `DF_1_NODELETE`.
<!-- INVARIANT: PAM-PANIC-HOOK-CHAINS -->

## Enrollment security properties

<!-- INVARIANT: ENROLL-VERIFY-BEFORE-PERSIST, ENROLL-DOUBLE-ENROLL-DISCARDS-FIRST, ENROLL-REPLACE-ORPHAN-GUARD, ENROLL-STORAGE-ERROR-FAILS-CLOSED, STORE-ROOT-ONLY-OWNERSHIP-MODE, STORE-SYMLINK-HARDENED, STORE-ATOMIC-NO-TEMP-LEFTOVER, STORE-BOUNDED-READS, STORE-MODE-VALIDATED-ON-LOAD -->

- **Verify before persist.** The CLI only writes a record after `verify_attestation` succeeds under the selected policy; a failed verification never persists anything.
- **Preflight before ceremony.** `enroll` validates store write preconditions and refuses an existing record without `--replace` before starting a Windows ceremony, so a failed write cannot orphan a newly created Windows credential; only `StoreError::NotFound` is treated as no record.
- **Double-enroll discards the first credential.** When the first ceremony is rejected as unattested (`none`, or self-attested `packed` under Strict), the CLI discards that outcome and re-runs exactly one ceremony with a fresh challenge.
- **Root-only store.** `/etc/wsl_webauthn/credentials/` is `0700`, records and config are `0600`, all root-owned. The PAM hot path rejects extra group/other or setuid/setgid/sticky bits.
- **Symlink-hardened.** Every path component is `lstat`ed; a symlink is refused. Reads use `O_NOFOLLOW|O_NOCTTY|O_CLOEXEC` and compare the descriptor's `(dev, ino)` with the earlier `lstat` (`StoreError::PathChanged`).
- **Atomic writes.** `mkstemp` → `fchmod 0600` → `write` → `fsync(file)` → `rename`/`link` → `fsync(dir)`. Failure paths remove the temp file.
- **Bounded reads.** Records are capped at 256 KiB, config at 64 KiB, wire responses at 64 KiB, requests at 8 KiB; caps are enforced while reading.
- **No shell, no temp challenge file.** Requests travel over stdin via a length-prefixed frame; the runner spawns with an argument array and `current_dir = win_mnt`, so there is no shell and no on-disk challenge.

## PAM fail-closed mapping

From `crates/wsl-webauthn-pam/src/lib.rs` (the full mapping table and tests):

<!-- INVARIANT: PAM-ONE-SUCCESS-PATH, PAM-PANIC-ABORT, PAM-NON-AUTH-EXPORTS, PAM-FAIL-DELAY -->

- There is exactly one path to `PAM_SUCCESS`: a fully verified assertion.
- Panic in module code → `PAM_ABORT`.
- `pam_sm_setcred` → `PAM_SUCCESS`.
- Any other non-authentication `pam_sm_*` → `PAM_IGNORE`.
- Every non-panic authentication failure requests `pam_fail_delay(pamh, 2_000_000)` (2 s); a panic returns `PAM_ABORT` without requesting a delay. No attempt counter is persisted across processes.

> **Fall-through caveat.** `PAM_USER_UNKNOWN`/`PAM_AUTHINFO_UNAVAIL` fall through to the next method only when the PAM stack allows it (`sufficient`, or `[success=end default=ignore]`). The shipped profile is fail-through; keep the account's local password working (see [Don't lock yourself out](https://kirin-xiao.github.io/wsl-webauthn-pam/docs/install/#don-t-lock-yourself-out)).

## Accepted residual risk

- **Consent phishing / blinding.** An attacker who can reach the Windows session can attempt consent phishing; neither WebAuthn nor a custom PAM notice can make the OS prove *which process* raised the ceremony.
- **Not a roaming authenticator.** Machine loss/reset ⇒ re-enrollment by design. Windows cannot enumerate/delete non-resident platform credentials, so old keys from `--replace`/re-enrollment are orphaned (inert without their credential ID).
- The RP ID is a **scoping/display** mechanism, not a browser-grade origin guarantee.

## Cryptography and dependencies

- The verifier is pure Rust with no OpenSSL; dependencies are pinned in `Cargo.lock`, and `cargo-deny` checks advisories, licenses, and sources (`deny.toml`).
- **No advisory ignores.** `deny.toml` carries an empty `ignore` list; `no_private_key_in_src.rs` pins that no RSA private-key operation appears in production `src/`.
- Real-machine attestation vectors are **never committed** — they contain machine-linked key material and live only in the git-ignored `tests/vectors/local/`.

### Distribution integrity

The apt index is GPG-signed; release bytes carry separate SLSA provenance. `postinst` only registers a disabled profile and never enrolls.
