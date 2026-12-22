+++
title = "FAQ"
description = "Shared Windows accounts, multiple distros, machines without a TPM, and what happens when you upgrade."
weight = 6

[extra]
toc = false
+++

## Several Linux users share one Windows account — does that work?

Yes. Each Linux user enrolls separately with one root-owned record:

```sh
sudo wsl-webauthn-pam enroll --user <name>
```

## I installed it in one distro. What about my other distros?

The bridge binary and Windows Hello account/PIN/biometrics are shared, but each
distro/Linux user enrollment has its own Windows-side WebAuthn credential and
root-owned Linux record. Install and enroll once per distro.

## Can I use this on a machine without a TPM?

Only with `--allow-unattested`, on a machine you control — see the
[install page](@/docs/install.md#allow-unattested) and the
[security page](@/docs/security.md).

## Does it replace `sudo` or edit `sudoers`?

No. It is a pure PAM module and never touches `sudoers`.

## Does it replace my password?

No. Failed, declined, unavailable, or timed-out Hello attempts fall through to
your password — see
[Don't lock yourself out](@/docs/install.md#don-t-lock-yourself-out).

## What happens on uninstall?

`uninstall --all` removes everything the installer owns; `uninstall --user
<name>` removes one credential. If installed from apt, also run `sudo apt remove
wsl-webauthn-pam`. Details are on the [install page](@/docs/install.md).

## Do my WSL-Hello-sudo credentials migrate?

No — re-enroll from scratch. See [Prior art](@/docs/prior-art.md).

## I upgraded and sudo stopped working. Why?

An apt upgrade updates Linux files and stages the new bridge; copy it to Windows
then re-enroll:

```sh
sudo wsl-webauthn-pam install --skip-enroll --artifact-dir /usr/lib/wsl-webauthn-pam
sudo wsl-webauthn-pam enroll --replace
```

No flag disables the pin.

## Does it work for `su` as well as `sudo`?

Yes — anything that authenticates through PAM.

## Does it need the network, a cloud account, or an internet connection?

No network use at authentication time, no telemetry, and no account.

## Can I run it from a systemd service?

Usually not: systemd services often cannot reach the WSL interop session leader
and fail with `interop-unavailable`.

## Is WSL1 supported?

Unsupported. Use WSL2 with interop enabled.

## What exactly does the PAM module see?

The signature and assertion metadata — never your PIN, fingerprint, or face,
which stay in the Windows dialog.
