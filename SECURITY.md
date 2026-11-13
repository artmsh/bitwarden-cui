# Security notes

This file describes what BitwardenCUI does with secrets, where they can end up, and what the tests check. It has not had an external review.

## On disk

Everything lives in `~/Library/Application Support/BitwardenCUI` (or `$BWCUI_HOME`). The app sets the directory to mode 0700, and every file is written atomically (temp file and rename) with mode 0600 (`src/store.zig`).

| File | Contents |
|---|---|
| `device.json` | The installation's device identifier; it survives logout. |
| `account.json` | Server, email and KDF parameters. Also the protected user key (encrypted with the master key, as the server stores it), the protected RSA private key, and the refresh token encrypted with the user key. |
| `vault.json` | The last `/api/sync` response, with field values encrypted as on the server. It lets the app unlock offline. |
| `settings.json` | UI preferences. |
| `touchid.json` | Only while Touch ID unlock is on: a Secure Enclave key blob, an ephemeral P-256 public key, and the user key wrapped for them (below). |

Without Touch ID unlock, none of these is usable without the master password.

### Touch ID unlock

Turning it on in Settings (`src/touchid.zig`, `src/platform/touchid.swift`):

- The Secure Enclave makes a P-256 key that never leaves it. Its access control is `privateKeyUsage` plus `biometryCurrentSet`, with protection class `AfterFirstUnlockThisDeviceOnly`. It answers only after Touch ID, with the fingerprints enrolled at that moment. The blob in `touchid.json` is meaningful only to this Mac's enclave.
- An ephemeral P-256 key made in Zig does ECDH with the enclave key's public half. HKDF-SHA256 (salt `bwcui touch id v1`, info: user id and server) turns the shared secret into a 64-byte key. That key wraps the user key as an AES-CBC + HMAC EncString. The ephemeral private key and every intermediate are wiped at once.
- One Touch ID right after enrolling proves the stored key opens the vault; if it does not, the file is deleted.

Unlocking with it:

- The enclave does the ECDH after Touch ID, from the worker thread, so the prompt does not block the window. The prompt has no reuse window.
- The same HKDF unwraps the user key. It must then open the refresh token in `account.json`, the same MAC check the master password passes. The vault opens with exactly the state a password unlock leaves, and syncs.
- Swift (CryptoKit) handles only the enclave calls. The 32-byte shared secret is copied straight into a buffer the Zig side wipes. Everything else stays in wiped Zig memory. `tests/gui-touchid.sh` finds no copy of the user key in memory after lock.

When it stops working:

- **Cancel or "Use password":** nothing changes, and typing goes to the password field.
- **Lockout** after too many failed fingers: a message. The enrollment stays, and Touch ID works again once the Mac has been unlocked with its password.
- **Unusable enrollment:** another set of fingerprints, a key rotated on the server, or a damaged or edited `touchid.json` deletes the file and says so. The master password unlocks.
- **Settings or Log out:** turning it off in Settings deletes the file, and so does Log out.

Policy:

- At launch, the lock screen asks for Touch ID once by itself. After a lock (sleep, the timeout), it waits for the button, because the Mac may be unattended.
- Master-password re-prompt on items still asks for the master password.
- Anyone who can pass Touch ID on this Mac, as this user, can open the vault without the master password. That is the point of the feature, and it is off by default.
- Malware running as the user can read `touchid.json` but cannot use it without a finger on the sensor.

## In memory

- **App heap.** All allocations go through a wiping allocator (`src/secure.zig`). It zeroes every block on free with a wipe the optimizer cannot remove. It never lets libc `realloc` move a block, so an old copy is never released unwiped; anything that cannot resize in place goes through alloc, copy and a wiping free.
  Blocks of 1 MiB or more, such as the Argon2id work area (64 MiB by default) and a sync's response and JSON tree, are mapped on their own and unmapped right after the wipe. Freed memory therefore leaves the process at once. Otherwise malloc's cache of large blocks could keep it resident: an unlock was measured leaving 64–77 MB that way.
- **CUI heap.** CUI's own heap gets the same wipe-on-free policy through `cui_allocator`, which covers text-edit state, undo buffers, the frame arena and the clipboard cache. That path is always malloc-backed.
- **CUI fork patches** (`vendor/cui-bitwarden-cui.patch`):
  - The frame arena is zeroed every frame, so strings built for one frame (labels, field contents, password fields included) do not outlive it.
  - The typed-text buffer is zeroed after use.
  - A field declared as a password keeps no undo history, whether its text is revealed or not.
  - `cui_password_focused` tells the app that a password field has the keyboard.
- **Stacks.** Functions that have returned leave key schedules, HMAC pads and by-value keys on the stack. The worker thread zeroes 1 MiB of its stack after each job, and the UI thread zeroes 256 KiB on lock.
- **HTTP client.** Its buffers are freed through the wiping allocator on lock (`Http.reset`).
- **Core dumps.** The GUI and the CLI both set `RLIMIT_CORE` to 0 at start.
- **Paging.** Nothing is `mlock`ed, so a page that holds a secret can be paged out.

## Locking

The vault locks after the selected number of minutes (default 15) without a key press, click, scroll or typed text in the BitwardenCUI window, which is how Bitwarden's vault timeout counts. The timer uses a clock that keeps running while the Mac sleeps. The app also locks when the Mac sleeps, locks its screen or switches user; this setting defaults to on.

On lock, the UI wipes everything it holds: the item editor, generator output, re-prompt and confirm dialogs, the decoded vault view, the lock-screen field, the frame buffers, its copy of the last paste, and the text CUI keeps between frames (shaped right-to-left lines hold copies of what they shaped; `tests/memscan.sh` reveals a Hebrew password and checks it is gone after lock). A secret the app copied is cleared from the pasteboard at lock, whatever the clear delay, unless another app has copied something since. The worker wipes the keys and the decrypted vault as soon as its current job returns.

An item with master-password re-prompt asks before any of its secrets is shown or copied, its notes and old passwords included. In a collection that hides passwords, the password history is hidden as well, and the editor neither decrypts the hidden values (password, authenticator key, card number and code, hidden fields) nor sends them: a save keeps them as the server has them. The view shows no verification code from a hidden authenticator key, ⌘P and ⌘T copy nothing hidden, and a hidden card's list line carries no digits of its number. The CLI follows it too: `dump` gives `null` for those values and the history (as `bw get item` does), `totp` refuses, and `edit` keeps a value given as `null` (as `dump` writes it) and refuses JSON that sets one, or adds, changes or removes a hidden field. Read-only items are refused by `delete` and `restore` before anything is sent, from the item's `edit` and `permissions` in the sync; `edit` and the editor change only their folder and favorite, which are the member's own, through the server's partial update. This is a courtesy the organization asks for, not a protection: the member holds the key.

Only a refused grant (`401`, or `400` with `invalid_grant`) ends a session; another `400` (a proxy's page) is an error that keeps it. An ended session asks for the master password over the vault; nothing is deleted. "Log out" there leaves the encrypted offline copy on disk, as a lock does.

Fonts the embedded ones lack are mapped read-only from `/System/Library/Fonts` at start; their parsers are CUI's (stb_truetype and its OpenType shaper), so a modified system font is parsed by them.

## Clipboard and keyboard

A value copied out of the vault, or out of a password field, is marked `org.nspasteboard.ConcealedType`, which clipboard managers that honour the convention skip. The copy is cleared after the configured delay (default 30 s), but only if the pasteboard still holds it: a later copy by another app is left alone.

If the app quits before the delay is up, the pending clear runs at quit. That covers Cmd-Q, the Dock, the quit Apple event at logout, and SIGTERM, SIGINT and SIGHUP. Quit goes through `-[NSApplication terminate:]`, which exits without returning to the app's own shutdown, so the clear hangs off `NSApplicationWillTerminateNotification`; the signals are routed to the same path. Unsaved changes in the item editor hold back Cmd-Q and the close button but not the signals: whoever sends one wants the app gone, and the alternative, SIGKILL, would leave the copy behind. A crash or SIGKILL still leaves the copy on the pasteboard. `tests/quit-clipboard.sh` checks the quit path and the signals on a private named pasteboard.

While a password field has the keyboard, and only while the BitwardenCUI window is key and the app is active, the app turns on Secure Event Input (`EnableSecureEventInput`). The app re-checks these conditions on every frame, because the mode is system-wide and must not stay on for other apps.

## Network

HTTPS uses a patched copy of Zig 0.17.1's HTTP and TLS clients (`vendor/zigstd`). macOS decides whether a server certificate is trusted: the TLS handshake hands every certificate the server sent, along with the host name, to `SecTrustEvaluateWithError` with an SSL server policy (`src/platform/trust.c`). This is the same evaluation Safari and URLSession clients get, so it covers:

- trust settings, including *Never Trust*, and the login and System keychains;
- Apple's requirements for TLS server certificates;
- fetching missing intermediates.

The TLS client still verifies the handshake signature against the server certificate's key, so a trusted chain is only accepted from a server that holds its private key. When macOS rejects a certificate, the login screen shows macOS's reason, for example "Secure connection failed: “localhost” certificate is not trusted".

Stock Zig works differently on macOS. It reads every certificate in the two System keychain files and ignores trust settings and the login keychain. `vendor/zigstd/README.md` describes the patch, and `vendor/zigstd.patch` is the full diff.

Three tests cover this:

- **`src/trust.zig` unit tests** evaluate a captured public chain at a fixed time. The chain must be accepted for its host and rejected for another host and after it expires.
- **`tests/tls-trust.sh`** runs real handshakes over TLS 1.3 and TLS 1.2 against local servers with untrusted certificates.
- **`tests/trust-settings.sh`** adds a throwaway CA to the login keychain, first as a trusted root and then marked *Never Trust*, and logs in to a local server whose certificate that CA signed. The first login must reach the server and the second must be refused. Each trust-settings change asks for your password, so the script is run by hand and is not part of the automated runs. It passed on macOS 27.0.1; the *Never Trust* login was refused with macOS's reason, "User or administrator set … certificate as distrusted". With the keychain steps stubbed out, its checks also fail an always-trusting build and a run where the CA is missing from the keychain.

Only `https://` server URLs are accepted; `login` refuses an `http://` URL before sending anything. Each request is abandoned after 30 seconds without response bytes, or 5 minutes in all, and an answer is limited to 256 MiB (`BWCUI_HTTP_TIMEOUT_MS` and `BWCUI_HTTP_DEADLINE_MS` for the CLI), since Zig's client has no connect or read timeout of its own. A login must name its server: an empty one is refused rather than taken to mean bitwarden.com.

Zig's TLS 1.2 client offers no ECDSA cipher suites, so a server limited to TLS 1.2 with an ECDSA certificate cannot be reached.

WebAuthn and Duo two-step login open the server's connector page in `ASWebAuthenticationSession`, which returns the result to the app through a custom URL scheme. For WebAuthn on Vaultwarden, the server's `DOMAIN` must be set to its public URL.

## CLI

The `bwcui` CLI reads the master password from `$BWCUI_PASSWORD`. Other processes running as the same user can read a process's environment: `ps eww` shows the variable while the CLI runs, as checked on macOS 27.0.1. This is meant for scripts and tests, not for routine use on a shared account.

## Test coverage and its limits

`tests/memscan.sh` drives the GUI code in the headless harness:

- It types the master password, unlocks the PBKDF2 test account (which has an organization and an RSA key), shows an item password, and then locks.
- It then scans every readable region of its own process that could ever be writable.
- It looks for the master password, the master key, the stretched master key, the user key, the organization key, the RSA private exponent, the refresh token and the access-token signature. The harness keeps only masked copies of each secret.
- Positive controls run first: the user and organization keys and the tokens must be found while the vault is unlocked, and the item password while it is shown.
- After lock, every secret must be absent.

The scan does not cover:

- **Copies outside the scanned process.** That includes copies AppKit makes of key events and pasteboard strings, and the WindowServer and pasteboard-server processes.
- **Rendered pixels.**
  - With the software renderer, the last frame drawn while unlocked stays in an IOSurface until it is redrawn or released, at the latest 2 s after the last frame.
  - With the GL renderer, it stays in GPU memory.
  - Released surfaces go back to the system without being wiped by the app.
- **Swap.**

The `-Dbench-unlock` build option, used only for benchmarks, reads the master password from stdin into the lock screen. It defaults to off, so the code is not in normal or release builds.
