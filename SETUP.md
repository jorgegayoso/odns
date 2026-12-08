# ODNS setup from scratch

Every step and command to rebuild the whole system: VPS, DNS delegation,
server, keys, automatic renewal, the Windows client and the Android app. Follow it in
order; each command is one line, to paste on its own.

> **Paste one line at a time.** When a pasted line runs `ssh`, ssh reads any
> following pasted lines as its own input and they never run. Every command
> here is a single line (steps are chained with `&&`) for that reason.

## Your values

The commands use these. The commands reach the VPS by its DNS name, so a new VPS only needs new
Cloudflare records (section 3).

| What | Value |
| --- | --- |
| Domain (on Cloudflare) | `jorgegayoso.com` |
| ODNS zone | `odns.jorgegayoso.com` |
| Nameserver host | `ns-odns.jorgegayoso.com` |
| VPS addresses | IPv4 and IPv6 from your VPS provider's control panel |
| VPS system | Ubuntu 24.04 (Contabo) |
| Laptop | Windows 10/11 |
| Project folder | `%USERPROFILE%\Data\Programming\Util\ODNS` |
| Key folder (laptop) | `%USERPROFILE%\.odns` |

## What lives where

| File | Where | Secret? | If lost |
| --- | --- | --- | --- |
| `root.key` | Laptop `%USERPROFILE%\.odns` + offline backup | **Yes, most important** | Every client must be reinstalled with a new root (section 12) |
| `root.pub` | Laptop, repo `client/root.pub` | No | Re-derive from backup of `root.key` |
| `upload_key` | Laptop `%USERPROFILE%\.odns` | Yes (can only replace the certificate) | Make a new one (section 7) |
| `online.key` | VPS `/etc/odns` | Yes | Re-run section 7 |
| `day-*.key` | VPS `/var/lib/odns` | Yes, short-lived | Regenerated automatically |
| `id_ed25519_server` | Laptop `%USERPROFILE%\.ssh` | Yes (root on the VPS) | Use the Contabo VNC console to add a new key |
| `odns-release.jks` | Laptop `%USERPROFILE%\.odns` + offline backup, and as a GitHub secret | Yes | Android users must uninstall and reinstall to get updates signed with a new key |

---

## 1. Laptop tools

Normal Command Prompt:

```
winget install GoLang.Go && winget install Git.Git && winget install GitHub.GitHubDesktop
```

Close and reopen Command Prompt so the new programs are on the path.

## 2. Get the code

```
cd /d %USERPROFILE%\Data\Programming\Util && git clone https://github.com/jorgegayoso/odns ODNS && cd ODNS
```

Build it (this also runs the tests):

```
call build.cmd
```

## 3. DNS records (Cloudflare dashboard)

In Cloudflare, open `jorgegayoso.com`, then **DNS → Records**, and add:

| Type | Name | Content | Proxy status |
| --- | --- | --- | --- |
| A | `ns-odns` | your VPS's IPv4 address | DNS only (grey cloud) |
| AAAA | `ns-odns` | your VPS's IPv6 address | DNS only (grey cloud) |
| NS | `odns` | `ns-odns.jorgegayoso.com` | (none) |

Do not add a DS record for `odns`. After a few minutes, check from the
laptop: the first command must print the VPS's address, the second must
name `ns-odns.jorgegayoso.com`:

```
nslookup ns-odns.jorgegayoso.com 1.1.1.1
```

```
nslookup -type=NS odns.jorgegayoso.com 1.1.1.1
```

## 4. SSH key for the VPS

Create the key (press Enter twice for no passphrase, or set one):

```
ssh-keygen -t ed25519 -C laptop -f %USERPROFILE%\.ssh\id_ed25519_server
```

Copy it to the VPS (asks for the root password one last time):

```
type %USERPROFILE%\.ssh\id_ed25519_server.pub | ssh root@ns-odns.jorgegayoso.com "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

Tell ssh to use it for the VPS:

```
(echo Host ns-odns.jorgegayoso.com& echo     IdentityFile ~/.ssh/id_ed25519_server)>> %USERPROFILE%\.ssh\config
```

Test: this must print `key works` **without** asking for the root password:

```
ssh -n root@ns-odns.jorgegayoso.com "echo key works"
```

Only then, turn off password logins:

```
ssh -n root@ns-odns.jorgegayoso.com "printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-hardening.conf && sshd -t && systemctl restart ssh"
```

Check: this must fail with `Permission denied (publickey)`:

```
ssh -n -o PubkeyAuthentication=no root@ns-odns.jorgegayoso.com
```

If you ever lock yourself out, Contabo's control panel has a VNC console.

## 5. Update the VPS

```
ssh -n root@ns-odns.jorgegayoso.com "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && reboot"
```

Wait a minute for the reboot. Then check that security updates install
themselves (should print two lines ending in `"1";`):

```
ssh -n root@ns-odns.jorgegayoso.com "cat /etc/apt/apt.conf.d/20auto-upgrades"
```

If the file is missing:

```
ssh -n root@ns-odns.jorgegayoso.com "apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades"
```

## 6. Root key (laptop, once)

```
dist\windows\odns-keytool root-gen
```

**Back it up now**, to a USB stick or a password manager, and keep that
copy offline. Replace `E:` with your drive:

```
mkdir E:\odns-root-backup && copy %USERPROFILE%\.odns\root.key E:\odns-root-backup\ && copy %USERPROFILE%\.odns\root.pub E:\odns-root-backup\
```

Put the public half in the repo for the client installer:

```
copy /y %USERPROFILE%\.odns\root.pub client\root.pub
```

## 7. Server install with automatic key rotation

Make the upload key (no passphrase; it can only replace the certificate):

```
ssh-keygen -t ed25519 -N "" -C odns-upload -f %USERPROFILE%\.odns\upload_key
```

Put both public keys next to the server files:

```
copy /y %USERPROFILE%\.odns\root.pub dist\linux\ && copy /y %USERPROFILE%\.odns\upload_key.pub dist\linux\
```

Copy everything to the VPS and install Unbound, the server and its user:

```
ssh -n root@ns-odns.jorgegayoso.com "rm -rf /root/odns /root/odns-new" && scp -r dist\linux root@ns-odns.jorgegayoso.com:/root/odns-new && ssh -n root@ns-odns.jorgegayoso.com "mv /root/odns-new /root/odns && sh /root/odns/setup-server.sh"
```

Ignore its closing message about `keys.rec`; rotation replaces that. Turn on
rotation and create the upload account:

```
ssh -n root@ns-odns.jorgegayoso.com "sh /root/odns/setup-rotation.sh \"$(cat /root/odns/upload_key.pub)\""
```

Fetch the online public key, sign its certificate and upload it:

```
scp root@ns-odns.jorgegayoso.com:/etc/odns/online.pub %USERPROFILE%\.odns\ && dist\windows\odns-keytool renew -force
```

Start the server; the log must say `key rotation on`:

```
ssh -n root@ns-odns.jorgegayoso.com "systemctl enable odns-server && systemctl restart odns-server && sleep 1 && journalctl -u odns-server -n 5 --no-pager"
```

Check from the outside, through Cloudflare's resolver (expect
`status: NOERROR` and a TXT answer of escaped binary):

```
ssh -n root@ns-odns.jorgegayoso.com "dig @1.1.1.1 _keys.odns.jorgegayoso.com TXT"
```

## 8. Laptop: client and automatic renewal

**Administrator** Command Prompt (Start, type `cmd`, Ctrl+Shift+Enter):

```
cd /d %USERPROFILE%\Data\Programming\Util\ODNS && copy /y dist\windows\odns-stub.exe client\ && client\install.cmd
```

The installer tests a lookup first and changes nothing if it fails. Then
install the weekly certificate renewal:

```
mkdir "%ProgramFiles%\ODNS" 2>nul & copy /y dist\windows\odns-keytool.exe "%ProgramFiles%\ODNS\" && "%ProgramFiles%\ODNS\odns-keytool" renew-install
```

In Chrome, open `chrome://settings/security`: "Use secure DNS" must be off
or "With your current service provider". Clear Chrome's cache at
`chrome://net-internals/#dns` ("Clear host cache").

## 9. Check it works

```
"%ProgramFiles%\ODNS\odns-stub" status
```

Expect "DNS is redirected to the stub", your ISP's resolver as upstream,
and "Key record: verified".

```
nslookup example.com
```

Expect `Server: localhost`.

**On the wire:** install Wireshark (`winget install WiresharkFoundation.Wireshark`)
and Npcap (https://npcap.com/#download; winget's Wireshark lacks it).
Capture on WiFi with the display filter below while browsing; it must stay
empty:

```
dns && !(dns.qry.name contains "odns.jorgegayoso.com")
```

With the filter `dns` you should see only 324-byte TXT queries for long
random names under `odns.jorgegayoso.com`.

## 10. Publish for colleagues

In GitHub Desktop: **File → Add local repository**, pick the ODNS folder
(if it is not a repository yet, click "create a repository", name `odns`,
Git ignore and License **None**). Check the file list contains no `.zip`,
`dist` or `.key` files, commit, and **Publish repository** (untick "Keep
this code private").

On github.com/jorgegayoso/odns: **Releases → Create a new release**, tag
`v0.1.0` (increase it each time), **Publish**. The Actions tab builds
`odns-client-windows.zip`, `odns-server-linux.zip` and (once section 13 is
done) `odns-android.apk`, and attaches them within about five minutes.
Colleagues use https://github.com/jorgegayoso/odns/releases/latest.

---

## 11. Maintenance

| Task | How often | Automatic? |
| --- | --- | --- |
| New server key | Daily | Yes (VPS) |
| Certificate renewal | Yearly; attempted weekly from 60 days before expiry | Yes (laptop task; laptop must be on sometime in that window) |
| Ubuntu security updates | Daily | Yes, if section 5's check passed |
| Reboot after kernel updates | When the login message says "System restart required" | No: `ssh -n root@ns-odns.jorgegayoso.com "reboot"` |
| Domain and VPS payment | Yearly / monthly | Your provider's billing |

Useful checks:

```
ssh -n root@ns-odns.jorgegayoso.com "systemctl status odns-server unbound --no-pager | head -20 && journalctl -u odns-server -n 20 --no-pager"
```

```
type %USERPROFILE%\.odns\renew.log
```

```
type "%ProgramData%\ODNS\stub.log"
```

Updating the code after a change: run `call build.cmd`, then the copy line
of section 7 with `setup-rotation.sh` instead of `setup-server.sh` (it
reinstalls the binaries and keeps all keys), then restart:

```
ssh -n root@ns-odns.jorgegayoso.com "rm -rf /root/odns /root/odns-new" && scp -r dist\linux root@ns-odns.jorgegayoso.com:/root/odns-new && ssh -n root@ns-odns.jorgegayoso.com "mv /root/odns-new /root/odns && sh /root/odns/setup-rotation.sh \"$(cat /root/odns/upload_key.pub)\" && systemctl restart odns-server"
```

(Copy `root.pub` and `upload_key.pub` into `dist\linux` first, as in section 7.)

## 12. Recovery

**New laptop.** Copy `%USERPROFILE%\.odns` (or restore `root.key` and
`root.pub` from the backup), `%USERPROFILE%\.ssh\id_ed25519_server`, its
`.pub`, `config` and `known_hosts`. Then sections 1, 2 and 8. If
`upload_key` was lost, make a new one and re-run the `setup-rotation.sh`
line of section 7.

**New or rebuilt VPS.** If its addresses changed, update the Cloudflare A
and AAAA records (section 3) and remove the old host key from the laptop
(`ssh-keygen -R ns-odns.jorgegayoso.com`). Then sections 4, 5 and 7; the setup scripts
detect the new addresses. Clients need no change: they find the server
through DNS and trust the same root.

**Root key lost or stolen.** Generate a new root (section 6, after moving
the old files out of `%USERPROFILE%\.odns`), redo section 7 from "Fetch the
online public key", publish a new release, and have everyone reinstall:
the installer replaces the trusted root key and keeps their other settings.
There is no remote revocation, so if the old key was stolen, ask people to
reinstall promptly. Your own laptop's `config.json` may also list the old
key under `root_keys`; delete that line.

**DNS broken on a laptop.** Administrator Command Prompt:

```
"%ProgramFiles%\ODNS\odns-stub" pause 30m
```

or, to remove ODNS and restore the previous DNS settings:

```
"%ProgramFiles%\ODNS\odns-stub" uninstall
```

---

## 13. Android app: signing key and first build (once)

Android only installs an update if it is signed with the same key as the
installed app, so the app is signed with one permanent key, kept as a
GitHub secret.

Install a JDK (for `keytool`), then open a new Command Prompt:

```
winget install EclipseAdoptium.Temurin.17.JDK
```

Create the key. It asks for a password twice: pick a long one and keep it in
your password manager.

```
keytool -genkeypair -keystore %USERPROFILE%\.odns\odns-release.jks -storetype PKCS12 -alias odns -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=ODNS"
```

Back it up next to the root key (replace `E:`):

```
copy %USERPROFILE%\.odns\odns-release.jks E:\odns-root-backup\
```

Copy it to the clipboard as text:

```
powershell -NoProfile -Command "[Convert]::ToBase64String([IO.File]::ReadAllBytes(\"$env:USERPROFILE\.odns\odns-release.jks\")) | Set-Clipboard"
```

On github.com/jorgegayoso/odns: **Settings > Secrets and variables >
Actions > New repository secret**, twice:

| Name | Value |
| --- | --- |
| `ANDROID_KEYSTORE_B64` | paste the clipboard |
| `ANDROID_KEYSTORE_PASSWORD` | the password you chose |

Try a build without making a release: **Actions > release > Run workflow**.
After about five minutes the run's page offers `android` and
`windows-and-server` downloads. If a step fails, its log says why. Releases
(section 10) then attach `odns-android.apk` automatically.

To build locally instead, install Android Studio, then:
`go install golang.org/x/mobile/cmd/gomobile@latest`, `gomobile init`,
`gomobile bind -target=android -androidapi 26 -o android/app/libs/odnsmobile.aar ./mobile`,
copy `client/root.pub` to `android/app/src/main/assets/`, and open the
`android` folder in Android Studio.
