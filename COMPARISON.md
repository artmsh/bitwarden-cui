# BitwardenCUI compared with Bitwarden.app

The comparison is with Bitwarden's desktop app, version 2026.10.4, from `/Applications`. In the feature table, Bitwarden.app's side comes from its UI and from strings in its `app.asar`. BitwardenCUI's side comes from this repository's code and tests.

## Features

| Feature | Bitwarden.app 2026.10.4 | BitwardenCUI |
|---|---|---|
| Item types: login, secure note, card, identity, SSH key | yes | yes |
| Create, edit, trash, restore, delete permanently | yes | yes |
| Folders (create, rename, delete), favorites | yes | yes |
| Organization items, collections | yes | yes: filter by collection; new items can go into an organization's collections |
| TOTP codes, password history, master-password re-prompt | yes | yes |
| Password and passphrase generator | yes | yes |
| PBKDF2 and Argon2id accounts | yes | yes |
| Two-step login: authenticator, email, YubiKey OTP, WebAuthn, Duo | yes | yes; Duo is tested only up to the redirect |
| Auto-lock after inactivity, lock on sleep or screen lock | yes | yes |
| Clipboard clearing | yes | yes; copies are also marked concealed |
| Attachments | view, download, upload | names and sizes only |
| Passkeys stored in login items | yes | shown, and preserved on edit |
| Archive | yes | no |
| Send | yes | no |
| Import, export | yes | no |
| Log in with SSO | yes | no |
| Unlock with Touch ID | yes | yes |
| Browser integration, SSH agent | yes | no |
| Platforms | macOS, Windows, Linux | macOS 13 or later |

## Resource use

All measurements were taken on an Apple M5 running macOS 27.0.1. BitwardenCUI was the ReleaseSafe build and Bitwarden.app was version 2026.10.4. Each app was given a data directory of its own (`BWCUI_HOME`, `BITWARDEN_APPDATA_DIR`), so neither touched an existing profile.

Two measures were taken:

- **Memory** is the total `footprint -j` of the app's process tree. For Bitwarden.app that tree is the main process and its Electron helpers.
- **Idle CPU** is the CPU time the tree used over 30 s with nobody touching it, as a percentage of one core. It is summed from `ps -o time`.

| Build | Value |
|---|---|
| BitwardenCUI | 2.0 MB (`du -sh` of the `.app`; 1.8 MB before right-to-left shaping and the composition table) |
| Bitwarden.app | 1.0 GB |

### Login screen, first start

The three apps ran in turn: the BitwardenCUI software renderer, then its OpenGL renderer, then Bitwarden.app, repeated three times. Every run started from an empty data directory.

- **Time to window** runs from launch until the process has a window on screen, read from `CGWindowListCopyWindowInfo`. It does not wait for the window's content: Bitwarden.app can show its window before its web content has rendered.
- **Memory** was measured 20 s after the window appeared, and idle CPU over the following 30 s.

| App | Time to window | Processes | Memory | Idle CPU |
|---|---|---|---|---|
| BitwardenCUI, software renderer | 149, 154, 163 ms | 1 | 46.8, 46.9, 47.1 MB | 0.30, 0.30, 0.77 % |
| BitwardenCUI, OpenGL renderer | 198, 208, 217 ms | 1 | 129.3, 130.4, 142.5 MB | 0.60, 0.63, 0.63 % |
| Bitwarden.app | 570, 580, 652 ms | 4 | 302.8, 303.3, 304.2 MB | 1.57, 1.63, 1.70 % |

### Unlocked, 1019 items

The account was the Argon2id test account, which has WebAuthn two-step login and 1019 items.

- **BitwardenCUI** was a build with `-Dbench-unlock`, which reads the master password from stdin and submits it on the first frame. It was measured 25 s after its window appeared.
- **Bitwarden.app** was launched with `--remote-debugging-port`. `tests/bench/bw_desktop_login.clj` logged it in: it types the email and password, and it answers the WebAuthn prompt with a CDP virtual authenticator. That took 2.4 s from submitting the email to the open vault, which covers the password, the WebAuthn step and loading the vault. Bitwarden.app was measured after the vault had opened. The debugging port stayed open, but no client was attached during the measurement.

| App | Runs | Processes | Memory | Idle CPU |
|---|---|---|---|---|
| BitwardenCUI, software renderer | 3 | 1 | 54.7, 65.7, 65.9 MB | 0.50, 0.63, 0.73 % |
| BitwardenCUI, OpenGL renderer | 2 | 1 | 138.3, 151.5 MB | 0.83, 0.93 % |
| Bitwarden.app | 3 | 4 | 414.8, 415.7, 424.6 MB | 1.27, 2.13 % (2 runs) |

Bitwarden.app's memory, by process:

| Process | Memory |
|---|---|
| Renderer | 246 MB |
| Main | 111 MB |
| Helpers | 50 and 8 MB |

### System fonts

Since the system fonts for other scripts were added (mapped from `/System/Library/Fonts` at start), the ReleaseSafe build's login screen measured 44 MB with two IOSurface buffers and 56–57 MB in three runs with three (36 MB of them). Without the buffers that is about 20 MB, against about 22.5 MB in the login-screen runs above. The fonts' pages are clean and file-backed (11 MB resident in "mapped file"), so `footprint` does not count them, and macOS can drop them under memory pressure. The unlocked figures above predate the change and were not measured again.

BitwardenCUI's idle CPU includes the blinking caret in the search field, which has the keyboard after unlock.

The unlocked BitwardenCUI figures come from the build that judges certificates through macOS and puts heap blocks of 1 MiB or more on their own mappings. The login-screen figures come from the build before it; the login screen does no TLS and no KDF, which are the paths those changes touch. An earlier build kept them in malloc and was measured interleaved with this one. Its footprint varied between 59 and 147 MB on the same unlock, because malloc kept the freed 64 MiB Argon2id work area and about 13 MB of sync buffers resident for anywhere from seconds to minutes. With the change, three interleaved runs gave 62–66 MB.

Most of the spread between runs is the window's IOSurface buffers, of 12.1 MB each, which the measurement did not control. The software renderer held two buffers (24.3 MB) in its third unlocked run and in every login-screen run, and three (36.4 MB) in its first two unlocked runs; that is the 11 MB between the third unlocked run and the other two. The OpenGL renderer's two unlocked runs held 60.7 and 48.6 MB.
