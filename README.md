<h1 align="center">BitwardenCUI</h1>
<p align="center">Native macOS client for Bitwarden and Vaultwarden vaults, written in Zig, for the author's own use.</p>
<p align="center">
  <b>Stage:</b> alpha · <b>Target:</b> personal · <b>License:</b> <a href="LICENSE">Apache-2.0</a>
  <br>
  <a href="#building">Building</a> · <a href="#limitations">Limitations</a> · <a href="COMPARISON.md">Comparison</a> · <a href="SECURITY.md">Security</a>
</p>

<p align="center"><img src="docs/images/vault-item.png" width="720" alt="BitwardenCUI window: sidebar with types, folders and collections, the item list, and a GitHub login with its username, masked password, TOTP code with countdown, websites and notes"></p>
<p align="center"><sub>The test account's GitHub item, drawn by the software renderer in the headless test harness with fixture data (<a href="docs/images/capture.sh">docs/images/capture.sh</a>).</sub></p>

> [!WARNING]
> **Alpha.** An edit bug would change items on the server, so keep a recent export of any vault you open with it. So far it has run only against test accounts on a self-hosted Vaultwarden: unit tests and end-to-end suites pass there (127 CLI checks, 258 checks through the window, a memory scan after lock). It has no CI and has never opened a real vault or talked to bitwarden.com. It leaves alpha after a month as the daily client on a real vault without a damaged item.

## Features

- **Vault items.**
  - Item types: logins, secure notes, cards, identities and SSH keys.
  - Actions: create, edit, move to trash, restore and delete permanently.
  - An edit is refused if the item changed on the server after the editor opened it; nothing is overwritten.
  - Organization: folders, favorites, and organization items filtered by collection.
  - Item contents: password history, master-password re-prompt (it also covers notes and old passwords) and TOTP codes.
  - An organization's "hide passwords" also holds in the editor: the hidden values are not decrypted there, and a save keeps them. The view shows no verification code for a hidden authenticator key, the copy shortcuts copy nothing hidden, and a hidden card's list line shows no digits.
  - A read-only item opens in the editor with only its folder and Favorite changeable, the member's own; they are saved through the server's partial update.
  - Work started while a background sync runs (a save, a delete, the re-prompt, Touch ID's switch) waits for the sync and then runs.
- **Accounts.**
  - KDFs: PBKDF2 and Argon2id.
  - Two-step login: authenticator app, email, YubiKey OTP, security keys and passkeys (WebAuthn), and personal or organization Duo.
  - Offline unlock from the encrypted copy of the last sync.
  - Touch ID unlock (Settings, off by default). The vault key is kept for a Secure Enclave key that answers only after Touch ID with the fingerprints enrolled when it was turned on. Re-prompt on items still asks for the master password. [SECURITY.md](SECURITY.md#touch-id-unlock) has the design.
  - Sync in the background: at unlock, when the window gains focus at least 5 minutes after the last sync, and every 15 minutes while it keeps focus; never while locked. The selected item stays selected; one moved to the trash elsewhere closes. A failed background sync shows "Sync failed" and Retry in the sidebar's status line, with the reason in its tooltip, instead of a toast.
  - When the server ends the session (another device revoked it, or the master password changed there), the master password logs in again over the vault, and an open edit survives. "Log out" there keeps the offline copy until the next login.
- **Locking, clipboard and certificates.**
  - The vault locks after 15 minutes (configurable) without input in the window.
  - It also locks when the Mac sleeps, locks its screen or switches user.
  - Copied secrets are marked concealed and cleared after 30 seconds, or sooner when the vault locks or the app quits.
  - The window refuses to close or quit while the item editor has unsaved changes. Escape, a click outside or the close button closes an unchanged editor; with changes, the first one warns and a second one, with nothing changed in between, discards them. A popup or the generator over the editor takes its own Escape. A signal (SIGTERM, SIGINT, SIGHUP) still quits.
  - A lock throws away unsaved changes in the editor and says so on the lock screen.
  - Dates (updated, created, password history) show in the Mac's time zone and date format, and follow a change to either while the app runs. The CLI keeps the server's UTC ISO-8601 dates, as `bw` does.
  - Search ignores case (Unicode simple lowercase, Basic Multilingual Plane) and matches decomposed text (NFD, as in macOS file names) with composed text.
  - Text in any common script shows: glyphs the embedded fonts lack come from macOS system fonts (Arial, Menlo, Mshtakan, Tahoma, Kohinoor, Arial Unicode, Hiragino), mapped from disk. Hebrew and Arabic are laid out right to left and Arabic letters join; emoji and combining accents draw. Devanagari and other Indic scripts show without reordering or conjuncts.
  - macOS checks each server certificate, the same evaluation Safari uses, so trust settings and the login keychain apply.
  - Only `https://` servers are accepted, and a login must name its server (`https://vault.bitwarden.com` for Bitwarden's cloud). A request with no response bytes for 30 seconds, or still unfinished after 5 minutes, is abandoned, as is an answer over 256 MiB.
- **Generator.** Random passwords, and passphrases from the EFF large wordlist.
- **Footprint.** The app bundle is 2.0 MB. With a 1019-item vault unlocked, the app used 55–66 MB of memory. On the same Mac, Bitwarden.app 2026.10.4 used 415–425 MB. [COMPARISON.md](COMPARISON.md) has the method and the login-screen and CPU figures.
- **CLI.** `bwcui` is built from the same core and is used by the end-to-end tests. Its main commands are `login`, `sync`, `dump`, `create`, `edit`, `delete`, `restore`, `totp`, `folder-create`, `generate` and `logout`. `edit <id> < item.json` changes only the keys the JSON gives: JSON `null` clears a value, a part of another item type or a whole part set to `null` is refused, and JSON that changes nothing sends nothing (values equal to the server's count as unchanged, so `dump` output fed back sends nothing). `folder-create` prints the new folder's id. If the JSON carries a `revisionDate` other than the server's, the edit is refused unless `--force` is given. `edit` refuses items in the trash, `restore` items not in it, and `delete` takes only `--permanent`. For an organization member, `delete` and `restore` refuse read-only items and `edit` changes only their `folderId` and `favorite`. In a collection that hides passwords, `dump` shows them as `null`; `edit` keeps a value given as `null` and refuses one that sets it or adds, changes or removes a hidden field.

## Scope

- **For:** one person using a Vaultwarden or Bitwarden account from a Mac, who wants a native client with a small memory footprint. It has been tested only against Vaultwarden.
- **Not for:** anyone who needs Send, single sign-on, browser autofill, the SSH agent or attachment downloads. For those, use [Bitwarden's desktop app](https://bitwarden.com/download/).
- **Support:** personal project, not published; no support is offered.

## Requirements

- **To run:** macOS 13.0 or later. It has only been tested on an Apple M5 running macOS 27.0.1.
- **To build:**
  - Zig 0.17.1.
  - Xcode Command Line Tools; `xcrun` supplies the macOS SDK path.
- **Server certificate:** macOS must trust it, as it would for Safari ([SECURITY.md](SECURITY.md#network)).

## Building

```sh
zig build -Doptimize=ReleaseSafe          # zig-out/BitwardenCUI.app, ad-hoc signed, hardened runtime
cp -R zig-out/BitwardenCUI.app /Applications/
```

Other build steps:

- `zig build run` builds, signs and opens the app.
- `zig build cli` builds only `zig-out/bin/bwcui`.
- `zig build test` runs the unit tests and the C test of the patched software renderer.

```sh
zig-out/bin/bwcui generate --passphrase --words 4
```

```text
reiterate-deftly-freckles-doorman
```

Most suites need a Vaultwarden with the test accounts that `tests/fixtures/setup-all.sh` creates, and they read the accounts' passwords through [secretspec](https://secretspec.dev):

```sh
SECRETSPEC_REASON="bitwarden-cui E2E" secretspec run --profile default -- tests/e2e.sh
```

Each suite checks one thing:

- `tests/e2e.sh` checks the CLI.
- `tests/cli.sh` checks CLI argument and draft validation, partial edits, edit conflicts, concurrent writes, network errors, `dump` against `bw get item`, and an organization member's read-only and hidden-password collections (the member from `tests/fixtures/add_member.py`).
- `tests/gui-e2e.sh` checks reads and edits made through the window.
- `tests/gui-r3.sh` checks text in other scripts (ink where the text is, per script), search folding, re-prompted notes, hidden passwords in the editor, card brands, items deleted elsewhere while edited, and an expired session.
- `tests/gui-r4.sh` checks times in the Mac's time zone (and a zone change while open) and background sync: focus, the 5- and 15-minute intervals, a change made elsewhere, an unreachable server, Retry, and nothing while locked.
- `tests/gui-r5.sh` checks the round-4 QA findings through the window, as the owner and as the organization member: values with a NUL character (refused by the editor), work started during a sync, a successful change clearing "Sync failed", Touch ID's key file gone, Log out on the lock screen asking first, the login form's email message, the copy shortcuts and the card line under "hide passwords", and folder and Favorite of a read-only item.
- `tests/gui-touchid.sh` checks Touch ID unlock through the window with the real Secure Enclave: turning it on and off, unlock and sync, re-prompt, the user key gone from memory after lock, cancel, lockout, a damaged enrollment, and Log out. Nobody is at the sensor, so its enclave key has no Touch ID requirement; `tests/touchid-manual.md` is the check with a finger.
- `tests/gui-sidebar.sh` checks the sidebar with 300 extra folders: wheel scrolling to the end and back, the status line in place, a long name inside the sidebar, the scroll position and filter kept over a sync, and the Folders dialog's list.
- `tests/gui-regress.sh` checks the window with oversized items and long pastes, odd names, custom fields past the 16th, re-prompt on old passwords, Escape and unsaved changes, focus, search, lock, and an edit that races another client.
- `tests/twofactor-e2e.sh` checks WebAuthn and the Duo redirect.
- `tests/memscan.sh` checks for secrets left in memory after lock.
- `tests/autolock.sh` checks the auto-lock timing.
- `tests/present.sh` checks frame presentation.
- `tests/tls-trust.sh` checks certificate rejection through the CLI and the login window. It needs no account.
- `tests/quit-clipboard.sh` checks that quitting clears a copied secret. It needs no account.
- `tests/trust-settings.sh` checks that a login-keychain CA is trusted and that *Never Trust* is honoured. It needs no account, but it asks for your password at each trust-settings change, so run it by hand.

Configuration is read from these environment variables:

| Variable | Default | Effect |
|---|---|---|
| `BWCUI_HOME` | `~/Library/Application Support/BitwardenCUI` | Directory for the account, the vault cache and settings. |
| `BWCUI_RENDERER` | the Settings choice, else `sw` | `sw` is the software renderer and uses the least memory. `gl` is OpenGL. |
| `BWCUI_PASSWORD` | unset | The master password, for the CLI only. |
| `BWCUI_HTTP_TIMEOUT_MS` | `30000` | CLI only: abandon a request after this long without response bytes. `0` turns it off. |
| `BWCUI_HTTP_DEADLINE_MS` | `300000` | CLI only: abandon a request not finished after this long. `0` turns it off. |

The UI is drawn by a patched fork of [CUI](https://yappologistic.github.io/CUI/) in `vendor/cui` (MIT). `vendor/cui-bitwarden-cui.patch` is its diff against upstream commit 8b08b60. HTTPS uses Zig 0.17.1's HTTP and TLS clients, patched so that macOS judges certificates. They live in `vendor/zigstd`, with `vendor/zigstd.patch` as the diff, and `tools/vendor_zigstd.py` re-creates them.

## Limitations

- **Attachments** are listed by name and size but can only be downloaded from the web vault.
- **Passkeys** stored in login items are shown and preserved on edit, but they cannot be used to sign in anywhere.
- **Missing features:** Send, import and export, archive, SSO login, browser integration and the SSH agent.
- **Duo** is tested only up to the redirect back to the app. A full Duo login needs a Duo tenant, which the test setup lacks.
- **TLS 1.2 with ECDSA:** a server limited to TLS 1.2 with an ECDSA certificate cannot be reached, because Zig's TLS 1.2 client offers no ECDSA cipher suites.
- **Platform:** macOS only, and only Apple silicon has been tested.
