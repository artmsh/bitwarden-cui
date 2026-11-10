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

None of these is usable without the master password. There is no Touch ID or keychain-backed unlock, so no key is stored outside these files.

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

On lock, the UI wipes everything it holds: the item editor, generator output, re-prompt and confirm dialogs, the decoded vault view, the lock-screen field, the frame buffers, and its copy of the last paste. The worker wipes the keys and the decrypted vault as soon as its current job returns.

## Clipboard and keyboard

A value copied out of the vault, or out of a password field, is marked `org.nspasteboard.ConcealedType`, which clipboard managers that honour the convention skip. The copy is cleared after the configured delay (default 30 s), but only if the pasteboard still holds it: a later copy by another app is left alone.

If the app quits before the delay is up, the pending clear runs at quit. That covers Cmd-Q, the Dock, the quit Apple event at logout, and SIGTERM, SIGINT and SIGHUP. Quit goes through `-[NSApplication terminate:]`, which exits without returning to the app's own shutdown, so the clear hangs off `NSApplicationWillTerminateNotification`; the signals are routed to the same path. A crash or SIGKILL still leaves the copy on the pasteboard. `tests/quit-clipboard.sh` checks the quit path and the signals on a private named pasteboard.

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
