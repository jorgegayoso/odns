# ODNS: Oblivious DNS

Hides which websites you look up from your internet provider, and keeps any
single party from seeing both who asked and what was asked. A personal
implementation of Oblivious DNS (Schmitt et al., PETS 2019) with HPKE
(RFC 9180), for Windows clients and a Linux server.

Your provider's resolver sees your IP address but only encrypted queries.
The ODNS server sees the names but only the resolver's address, which many
customers share. Once installed it is invisible: Chrome and every other app
keep working as before.

## Install the client (Windows)

1. Download `odns-client-windows.zip` from the
   [latest release](https://github.com/jorgegayoso/odns/releases/latest).
2. Right-click the zip, choose **Properties**, tick **Unblock**, click OK,
   then extract it.
3. Right-click `install.cmd` and choose **Run as administrator**. It tests a
   lookup first and changes nothing if that fails.
4. In Chrome, open `chrome://settings/security` and make sure "Use secure
   DNS" is off or set to "With your current service provider".

To check it: `nslookup example.com` should name `localhost` as the server.
To remove it: run `uninstall.cmd` as administrator; your DNS settings return
to what they were.

## Install on Android (8.0 or newer)

1. On the phone, download `odns-android.apk` from the
   [latest release](https://github.com/jorgegayoso/odns/releases/latest) and
   open it. Allow your browser to install apps when Android asks.
2. Open **ODNS** and tap **Turn on**, then accept the VPN request. ODNS uses
   Android's VPN feature only to catch DNS lookups; all other traffic goes
   out normally.
3. To start it automatically and block lookups while it is off: Settings >
   Network & internet > VPN > ODNS (gear icon) > **Always-on VPN**.
4. Keep Settings > **Private DNS** on Off or Automatic, and in Chrome set
   "Use secure DNS" to off or "With your current service provider".

Android allows one VPN at a time: while another VPN app (such as Proton
VPN) is on, ODNS is off and that VPN's DNS is used.

**What you are trusting.** The client sends your lookups to the ODNS server
at `odns.jorgegayoso.com`, run by Jorge Gayoso. That server can see the
names you look up (not your IP address) and is configured to keep no logs.
It could in principle return false answers; it validates DNSSEC and you
trust it to pass results on honestly. ODNS hides the lookup, not the visit:
your provider still sees which IP addresses you connect to.

**Work laptops.** ODNS changes the computer's DNS settings. On a managed
machine, check with your IT department first. Company-internal names that
only your office DNS knows will not resolve through ODNS: add their
suffixes to `bypass_suffixes` in `%ProgramData%\ODNS\config.json`.

**Limits.** Lookups fail rather than leak if the server is unreachable
(`odns-stub pause 30m` gives plain DNS for a while). While a VPN is
connected, the VPN's DNS is used instead. The protection is strongest when
many people share the same provider's resolver. See the design notes for
the full threat model.

---

# Operator guide: running the server

Everything below is for running an ODNS server, not for using one.
[SETUP.md](SETUP.md) is the complete from-scratch runbook, with every
command in order, maintenance and recovery.

## What is here

| Path | What it is |
| --- | --- |
| `cmd/odns-server` | The server on the VPS: authoritative for `odns.jorgegayoso.com`, resolves through Unbound |
| `cmd/odns-stub` | The Windows client: a DNS server on 127.0.0.1 that Windows uses |
| `cmd/odns-keytool` | Generates and signs keys |
| `internal/hpke` | HPKE base mode, checked against the RFC 9180 test vectors |
| `internal/dnsmsg` | DNS wire-format codec |
| `internal/proto` | ODNS query and response formats |
| `internal/keys` | Key files and the signed key record |
| `internal/e2e` | End-to-end tests through a simulated ISP resolver |
| `internal/stubcore` | Client logic shared by Windows and Android |
| `internal/tun` | IPv4/IPv6 UDP packets for the Android tunnel |
| `mobile` | The engine the Android app calls (built with gomobile) |
| `android/` | The Android app (Kotlin) |
| `deploy/` | Unbound config, systemd unit, server setup script |

Only the Go standard library is used: there are no third-party dependencies.

## Setting up a server

Follow [SETUP.md](SETUP.md): it covers the VPS, the Cloudflare records, the
keys, automatic key rotation and the client, with every command in order.

## Everyday commands (administrator)

| Command | Effect |
| --- | --- |
| `odns-stub status` | Upstream resolver, adapter settings, key check |
| `odns-stub pause 5m` | Plain DNS for 5 minutes (captive-portal logins) |
| `odns-stub resume` | End a pause |
| `odns-stub uninstall` | Stop, remove the task, restore your DNS settings |
| `odns-stub restore` | Restore DNS settings only (if DNS is broken) |

The stub logs to `%ProgramData%\ODNS\stub.log`. It never logs names.

## If DNS stops working

The stub fails closed: if it cannot reach the ODNS server, lookups fail
rather than going out in the clear. To get plain DNS back at once:

```
"%ProgramFiles%\ODNS\odns-stub" pause 30m
```

or, if the stub is not running at all:

```
"%ProgramFiles%\ODNS\odns-stub" uninstall
```

## Checking for leaks

Capture with Wireshark (display filter `dns`) while browsing. Every query
should be a TXT query for a 253-character name ending in
`odns.jorgegayoso.com`, apart from local names such as `.local`.

## Publishing a release

`client/root.pub` holds the root public key that clients pin; copy it from
`%USERPROFILE%\.odns\root.pub`. Publishing a release on GitHub runs
`.github/workflows/release.yml`, which tests, builds and attaches
`odns-client-windows.zip`, `odns-server-linux.zip` and `odns-android.apk`.
The Android build needs the signing secrets from SETUP.md, section 13.

## Tests

```
go test ./...
```

`internal/e2e` runs the full path (client, simulated ISP resolver with 0x20
case randomisation, server, simulated Unbound) over real sockets, including
two-query long names, TCP fallback for large answers and clock-skew recovery.
