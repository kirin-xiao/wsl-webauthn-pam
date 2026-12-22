# Windows WebAuthn spike — findings

Empirical results from running the bridge on a real Windows host: WSL2 on
Windows 11, a local Windows user at the keyboard, TPM ready, Windows Hello
enrolled.

**Redaction rule:** account SID, username, and machine identifiers are not
recorded in this document, and machine-linked key material is never committed.
Captured vectors live only in the git-ignored `tests/vectors/local/`.

## Platform findings

- On the Windows 10 1903 (build 18362) API floor, `client_data_json_echo` is
  absent unless `WEBAUTHN_ASSERTION.dwVersion >= 6`. The bridge serializes it as
  `null`, and the PAM module treats `null` as "no echo".
- Windows Hello returns `fmt: "tpm"` with a two-certificate `x5c` chain (AIK leaf
  plus intermediate) verifying to the pinned Microsoft TPM Root 2014; the
  hardware TPM AAGUID is in the allow-list.
- A first-ever enrollment can return `fmt: "none"` with an empty `attStmt`
  instead of `tpm`. It is not a guaranteed outcome, so strict enrollment needs
  the double-enroll retry or explicit `--allow-unattested`.
- Windows exposes no API to enumerate or delete non-resident platform
  credentials. They are keyed by a credential-ID hash and invisible in Settings,
  so old keys from `--replace` or a new RP ID are orphaned but inert without
  their Linux-side credential ID.
- The Windows Hello dialog displays `user_name` and `Passkey for <RP_ID>`;
  `RP_NAME`, `user_display_name`, `challenge`, and `origin` are not shown. An
  embedded `VERSIONINFO` resource does not add a publisher line to the prompt.
- The dialog is a visible top-level window, appearing about a second into the
  ceremony, owned by the visible foreground window when usable (otherwise the
  bridge's hidden window). It does not reliably take foreground; the bridge tries
  best-effort foregrounding/flashing and emits `PROGRESS` lines without changing
  the ceremony result.
- The bridge's watchdog self-cancels at the requested `timeout_ms` and reports
  `timeout`; a genuine user cancel before the watchdog fires reports
  `user_cancelled`.

## Not exercised on this host

- **UV-required error path** (`not_available` / UV unavailable): would require a
  Windows account with Hello not enrolled. Unit tests cover the mapping.
- **aarch64**: no hardware.
- **`busy` (`NTE_EXISTS`)**: duplicate credential identity; not exercised.

## Local vectors

`tests/vectors/local/spike-enroll-assert.json` holds a real-machine enrollment +
assertion pair for the pinned RP, including machine-linked key material. It is
git-ignored and never committed. See [`spike/README.md`](spike/README.md).
