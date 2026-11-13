# Docs-vs-behaviour audit: README.md / COMPARISON.md / SECURITY.md

Audit stream: **docs-audit** (task-4). Date: 2026-11-11. Server: `https://vault.example`
(Vaultwarden), throwaway account `qa-docs-a@example.mail` (PBKDF2 600k), its own
`BWCUI_HOME=tmp/docs/home`. Binaries: the ones the Lead built
(`zig-out/bin/bwcui`, `zig-out/bin/bwcui-harness`, `zig-out/BitwardenCUI.app`);
**no build was run** by this stream.

Verdicts:

- **holds**: checked against the running binaries (live or hidden-window harness) and/or the
  source; the doc matches what the product does.
- **holds (code)**: the source does what the doc says, but the property cannot be observed
  from the CLI or hidden harness here (GUI-only, hardware-dependent, or a measurement that
  needs a ReleaseSafe build / visible window).
- **stale**: was true or slightly off; the number/statement no longer matches the repo.
- **wrong**: the product contradicts the doc.
- **unverifiable**: cannot be checked here without breaking the QA ground rules (no build,
  no visible window, no real vault); the row says what would be needed.

Evidence lives under `qa/logs/docs/`; scenarios under `qa/scen/docs/`. Claims are quoted
with file and line.

## README.md

| # | Claim (README) | How checked | Verdict | Evidence |
|---|---|---|---|---|
| R1 | L2 "Native macOS client ... written in Zig" | Mach-O arm64, Zig sources, AppKit/Foundation linked | holds | `qa/logs/docs/app-bundle.txt` |
| R2 | L13 "Alpha ... keep a recent export" | The app has no export (L102 says so), so the warning is consistent | holds | grep: no export in `src/` |
| R3 | L13 "21 CLI checks, 24 checks through the window, a memory scan after lock" | Static count of check sites: `tests/e2e.sh` = 21 (12 direct `ok` + 9 `chk`), `tests/gui-e2e.sh` = 26 (13 `eqv` + 13 `chk`), `memscan` mode exists | stale (window count is 26, not 24; CLI count exact) | grep counts, `qa/logs/docs/cli-edge.txt` |
| R4 | L13 "It has no CI" | no `.github`, no CI config in the repo | holds | `ls -a` |
| R5 | L13 "never opened a real vault or talked to bitwarden.com" | history claim, not observable | unverifiable | - |
| R6 | L18 item types: login, secure note, card, identity, SSH key | Created type 1/2/3/4/5 items through the CLI; synced back and dumped | holds | `qa/logs/docs/cli-json-edge.txt` |
| R7 | L19 create, edit, trash, restore, delete permanently | CLI create/delete live; delete/restore/permanent covered by `tests/e2e.sh` (baseline green per playbook); GUI paths in `vault_view.zig` | holds | `src/session.zig`, `src/cli.zig` |
| R8 | L20 folders, favorites, organization items filtered by collection | Created 7 folders live (duplicate names, emoji, 200-char, "/" and an empty name accepted); the sidebar lists them; collection filter in `vault_view.passes` | holds | `qa/logs/docs/store-matrix.txt`, OCR of `tmp/docs/shots-live/02-vault.png` |
| R9 | L21 password history, master-password re-prompt, TOTP codes | `dump` emits `passwordHistory`; history UI + re-prompt in `vault_view.zig`/`dialogs.zig`; TOTP verified against an independent oracle | holds | `qa/logs/docs/totp.txt` |
| R10 | L23 KDFs PBKDF2 and Argon2id | PBKDF2 600k login live; Argon2id parameters parsed/driven in `crypto.zig` and the fixture account (Playbook) | holds | live login, `tests/fixtures/register.py` |
| R11 | L24 two-step login: authenticator, email, YubiKey OTP, security keys/passkeys (WebAuthn), personal/org Duo | `api.zig` providers 0,1,3,7,2,6 + UI branches; WebAuthn/Duo connector code | holds (code) | `src/api.zig`, `src/twofactor.zig` |
| R12 | L25 offline unlock from the encrypted copy of the last sync | Valid `vault.json`, account pointed at a closed port: CLI `dump-cached` and the hidden window both unlock and show the cached vault ("Offline copy") | holds | `qa/logs/docs/store-matrix.txt` (offline rows), OCR `tmp/docs/shots-offline/02-vault.png` |
| R13 | L27 vault locks after 15 minutes (configurable) without input | Default 15 in `store.zig`; `bwcui-harness autolock` with 1 min locked **60.015 s** after the last activity (not before 80 s) | holds | autolock run in `tmp/docs/autolock-out`, `src/store.zig` |
| R14 | L28 locks when the Mac sleeps, locks its screen or switches user | `NSWorkspaceWillSleep`, `com.apple.screenIsLocked`, `NSWorkspaceSessionDidResignActive` observers -> `lockNow` when `lockOnSleep` (default on) | holds (code) | `src/platform/macos.m`, `src/gui/app.zig` |
| R15 | L29 copied secrets concealed, cleared after 30 s, cleared at quit | Concealed type + clear delay in `bwp_clipboard_set` (30 s default, change-count guarded); quit/signal path in `bwp_shutdown`; `tests/quit-clipboard.sh` needs no account | holds (code; baseline suite) | `src/platform/macos.m`, `tests/quit-clipboard.sh` |
| R16 | L30 macOS checks each server certificate (same evaluation as Safari) | Live: CLI and hidden login window reject a self-signed localhost cert with macOS's own reason | holds | `qa/logs/docs/tls.txt` |
| R17 | L31 random passwords + passphrases from the EFF large wordlist | 400 passwords: only A-Z/a-z/0-9/!@#$%^&*, all four classes present, exact lengths; 300 passphrases: every word in `src/eff_large_wordlist.txt` (7776 entries, the EFF list) | holds | `qa/logs/docs/generator.txt` |
| R18 | L32 "app bundle is 1.8 MB" | The on-disk bundle is the **Debug** test build: 6.9 MB, 35 396 symbols. A ReleaseSafe build is needed for this number, and building is the Lead's job | unverifiable | `qa/logs/docs/app-bundle.txt` |
| R19 | L32 "55-66 MB with a 1019-item vault unlocked" | Same: needs the ReleaseSafe build + visible window. Context: the Debug harness peaks at 155 MB (11 items) / 168 MB (3011 items) | unverifiable | `qa/logs/docs/gui-memory.txt` |
| R20 | L32 "Bitwarden.app 2026.10.4 used 415-425 MB" | Version and 1.0 GB bundle confirmed; memory needs launching the app (display is the Lead's) | unverifiable (version holds) | PlistBuddy, `du` |
| R21 | L33 CLI main commands | All present and exercised; the CLI also has `dump-cached`, `webauthn-url`, `parse-callback` ("main" is not exhaustive) | holds | `src/cli.zig` |
| R22 | L37 "tested only against Vaultwarden" | All live work here was against vault.example; no bitwarden.com traffic | holds | - |
| R23 | L38 Not for: Send, SSO, Touch ID unlock, browser autofill, SSH agent, attachment downloads | No implementation in `src/`; SSH **items** exist but no agent | holds (code) | grep over `src/` |
| R24 | L43 macOS 13.0 or later; tested on Apple M5/macOS 27.0.1 | `LSMinimumSystemVersion = 13.0` in the built bundle and in the build target; this Mac is M5 / macOS 27.0.1 | holds | `qa/logs/docs/app-bundle.txt` |
| R25 | L45 Zig 0.17.1 | `zig version` -> 0.17.1 | holds | `qa/logs/docs/generator.txt` |
| R26 | L52 build -> app bundle "ad-hoc signed, hardened runtime" | `codesign -dv`: flags=0x10002(adhoc,runtime) | holds | `qa/logs/docs/app-bundle.txt` |
| R27 | L63-68 `bwcui generate --passphrase --words 4` prints four EFF words joined by "-" | Ran it: 4 words, hyphen separated, all in the EFF list; the README's sample words are in the list (the exact words differ per run) | holds | `qa/logs/docs/generator.txt` |
| R28 | L76-86 each suite checks one thing; `tls-trust.sh` and `quit-clipboard.sh` need no account | Read the scripts: both use local servers / private pasteboards, no account; both build first (so this stream did not run them as-is) | holds (read) | `tests/tls-trust.sh`, `tests/quit-clipboard.sh` |
| R29 | L86 `trust-settings.sh` asks for your password at each trust-settings change | Script edits the login keychain and is documented as manual | holds (read); not runnable here | `tests/trust-settings.sh` |
| R30 | L88-94 `BWCUI_HOME`, `BWCUI_RENDERER` (sw default from Settings), `BWCUI_PASSWORD` (CLI only) | `BWCUI_HOME` honoured; the default `$HOME/Library/Application Support/BitwardenCUI` was created 0700 with 0600 files; `BWCUI_RENDERER` in `main.zig`; the CLI takes the password only from the env | holds | `qa/logs/docs/permissions.txt`, `src/main.zig`, `src/cli.zig` |
| R31 | L96 UI drawn by a patched CUI fork in `vendor/cui` (MIT), patch is the diff against upstream 8b08b60 | Patch applies to the `vendor/cui` sources, 40 hunks incl. the documented zeroing/password patches; `vendor/cui/THIRD_PARTY.md` and the vendored tree exist | holds (code) | `vendor/cui-bitwarden-cui.patch` |
| R32 | L96 HTTPS uses patched Zig 0.17.1 std clients; `tools/vendor_zigstd.py` re-creates them | `vendor/zigstd/{http_client,tls_client}.zig` + `vendor/zigstd.patch` (19 hunks) exist; the tool asserts the 0.17.1 version before patching | holds (code) | `tools/vendor_zigstd.py`, `vendor/zigstd/README.md` |
| R33 | L100 attachments listed by name and size, downloads only from the web vault | `vault_view.zig` lists the decrypted file name with the size and says downloads happen in the web vault; `dump` carries the attachment fields. No fixture item has an attachment, so not seen live | holds (code) | `src/gui/vault_view.zig` |
| R34 | L101 passkeys shown and preserved on edit, unusable here | The fido2Credentials count is shown; the update body copies the whole login object first, so passkeys survive a save. Wording tension: the UI line says "sign in with it from a browser with the Bitwarden extension", README says "cannot be used to sign in anywhere" (true of this app) | holds (code), wording nit | `src/vault.zig`, `src/edit.zig`, `src/gui/vault_view.zig` |
| R35 | L102 missing: Send, import/export, archive, SSO, Touch ID, browser integration, SSH agent | Nothing in `src/` (no /sends, no import/export, no Touch ID/LAContext, no keychain item storage) | holds (code) | grep over `src/` |
| R36 | L103 Duo tested only up to the redirect | `twofactor.zig` implements the connector redirect; `tests/twofactor-e2e.sh` noted in the Playbook | holds (code) | `src/twofactor.zig` |
| R37 | L104 TLS 1.2 + ECDSA server cannot be reached | Live: login to an `openssl s_server -tls1_2` with an ECDSA cert fails (as claimed). The message is only "login failed: Network " - finding 003 | holds (claim); message finding filed | `qa/logs/docs/tls.txt` |
| R38 | L105 macOS only; only Apple silicon tested | Bundle is arm64 only; `build.zig` forces .macos | holds | `qa/logs/docs/app-bundle.txt` |

## SECURITY.md

| # | Claim (SECURITY) | How checked | Verdict | Evidence |
|---|---|---|---|---|
| S1 | L7 directory 0700, every file atomic (temp+rename) 0600 | Fresh home: dir drwx------, device.json -rw-------; account home: all files -rw-------; no .tmp leftovers; logout removes account/vault, keeps device.json | holds | `qa/logs/docs/permissions.txt` |
| S2 | L11-14 what each file holds (device id survives logout; account key/KDF/token; encrypted sync cache; settings) | Inspected a real store: account.json has server/email/KDF/protectedUserKey/protectedPrivateKey/refreshToken; vault.json is the encrypted sync; device.json unchanged across logout | holds | `qa/logs/docs/permissions.txt` |
| S3 | L16 none of these usable without the master password | No plaintext secret found in any store file (grep for the account password and item values). `settings.json` does hold lastServer/lastEmail in clear - metadata, not usable | holds | grep over `tmp/docs/home/*.json` |
| S4 | L20 wiping allocator; never lets libc realloc move a block | `secure.zig`: every free zeroes; wRemap only in place, else alloc+copy+free | holds (code) | `src/secure.zig` |
| S5 | L21 1 MiB+ blocks mapped on their own and unmapped after the wipe | big = 1 MiB switches to the page allocator; wFree munmaps 1 MiB+; resize across the threshold refused | holds (code) | `src/secure.zig` |
| S6 | L22 CUI heap gets the same wipe-on-free policy, always malloc-backed | cAllocWipe/cReallocWipe/cFreeWipe passed as cui_allocator | holds (code) | `src/secure.zig`, `src/main.zig` |
| S7 | L23-27 CUI fork patches: frame arena zeroed each frame, typed text zeroed, password fields keep no undo, cui_password_focused | All four present as patch hunks | holds (code) | `vendor/cui-bitwarden-cui.patch` |
| S8 | L28 worker zeroes 1 MiB of stack after each job, UI 256 KiB on lock | worker.zig scrubStack(1 MiB); app.zig scrubStack(256 KiB) on lock | holds (code) | both files |
| S9 | L29 HTTP client buffers freed through the wiping allocator on lock (Http.reset) | Session.lock -> http.reset() | holds (code) | `src/session.zig`, `src/api.zig` |
| S10 | L30 GUI and CLI set RLIMIT_CORE 0 at start | hardenProcess() first in both mains; six deliberate CLI aborts (finding 002) left **no** core files | holds (empirical) | `qa/logs/docs/cli-json-edge.txt`, find for core = none |
| S11 | L31 nothing mlock'ed | No mlock in `src/` | holds (code) | grep |
| S12 | L35 timeout counts window inactivity, default 15 min, clock keeps running while asleep, lock on sleep/screen lock/user switch default on | boot-clock arithmetic in autoLock; default 15 in Settings; event -> lockNow; measured 60.015 s for a 1-minute setting | holds (mechanism measured) | `src/gui/app.zig`, autolock run |
| S13 | L37 on lock the UI wipes editor/generator/dialogs/vault/paste and the worker wipes keys/vault when its job returns | wipeUiSecrets + worker.requestLock | holds (code) | `src/gui/app.zig`, `src/worker.zig` |
| S14 | L41 copy concealed; cleared after configured delay only if the pasteboard still holds it | bwp_clipboard_set writes ConcealedType + dispatch_after; clear_if_ours compares changeCount | holds (code) | `src/platform/macos.m` |
| S15 | L43 quitting before the delay clears the pending copy (Cmd-Q, Dock, logout event, SIGTERM/INT/HUP) | NSApplicationWillTerminateNotification -> bwp_shutdown; signals routed to [NSApp terminate:]; `tests/quit-clipboard.sh` covers it | holds (code + baseline) | `src/platform/macos.m` |
| S16 | L45 Secure Event Input only while a password field has the keyboard and the window is key/app active, re-checked every frame | bwp_secure_input conditions; app.frame calls it every frame | holds (code) | `src/platform/macos.m`, `src/gui/app.zig` |
| S17 | L49-53 macOS judges the chain (SSL policy, trust settings, login keychain, missing intermediates) | trust.c uses SecPolicyCreateSSL + SecTrustEvaluateWithError; live rejection of an untrusted chain through both binaries | holds (rejection verified; keychain trust is what the manual trust-settings.sh covers) | `src/platform/trust.c`, `qa/logs/docs/tls.txt` |
| S18 | L55 login screen shows macOS's reason, e.g. "Secure connection failed: localhost certificate is not trusted" | Hidden-window run against the self-signed server printed exactly that | holds | `qa/logs/docs/tls.txt` |
| S19 | L57 stock Zig reads the two System keychain files and ignores trust settings/login keychain | Installed Zig 0.17.1 std/crypto/Certificate/Bundle/macos.zig reads exactly /System/Library/Keychains/SystemRootCertificates.keychain and /Library/Keychains/System.keychain and never calls SecTrust | holds | Zig std source, `vendor/zigstd/README.md` |
| S20 | L61 src/trust.zig unit tests: fixed-time public chain accepted for its host, rejected for another host and after expiry | Five tests present; not run (no build) | holds (code) | `src/trust.zig` |
| S21 | L62 tests/tls-trust.sh does real TLS 1.3 and 1.2 handshakes with untrusted certs | Script starts local openssl s_server for both; this stream reproduced the same two cases live with the existing binaries | holds | `tests/tls-trust.sh`, `qa/logs/docs/tls.txt` |
| S22 | L63 trust-settings.sh adds a CA to the login keychain, trusts it, then *Never Trust* and re-checks | Script does exactly that; it needs keychain password prompts | unverifiable here | `tests/trust-settings.sh` |
| S23 | L65 TLS 1.2 client offers no ECDSA cipher suites | Zig 0.17.1 TLS 1.2 list has only AES-GCM/CHACHA20 with ECDHE_RSA; live test: TLS 1.2 ECDSA unreachable, TLS 1.2 RSA reaches the trust check | holds | `qa/logs/docs/tls.txt`, Zig std/crypto/tls/Client.zig |
| S24 | L67 WebAuthn/Duo open the connector in ASWebAuthenticationSession and return through a custom scheme; Vaultwarden DOMAIN must be public | macos.m ASWebAuthenticationSession with scheme "bitwarden"; twofactor.zig builds connector URLs and parses callbacks (unit-tested) | holds (code) | `src/platform/macos.m`, `src/twofactor.zig` |
| S25 | L71 the CLI takes the password from the env; ps eww shows it | The CLI only reads BWCUI_PASSWORD (no argv password). ps itself is blocked in this QA sandbox ("Operation not permitted"), so the exposure was not re-observed | holds (code); process-env visibility unverified here | `src/cli.zig`, sandbox denial |
| S26 | L75-81 tests/memscan.sh scans for the listed secrets, positive controls first, after-lock absences | bwcui-harness memscan implements exactly the listed controls/secret set | holds (code + baseline suite) | `src/harness.zig` |
| S27 | L83-91 scan limits: copies in other processes, rendered pixels (software 2 s IOSurface, GL GPU), swap | Harness/lock code comments + Playbook baseline; pixels not inspectable here | holds (code); pixel claims unverified | `src/harness.zig` |
| S28 | L92 -Dbench-unlock defaults off, code not in normal/release builds | build.zig option default false; BWCUI_BENCH_UNLOCK string absent from both current binaries | holds (empirical) | `build.zig`, `qa/logs/docs/app-bundle.txt` |

## COMPARISON.md

| # | Claim (COMPARISON) | How checked | Verdict | Evidence |
|---|---|---|---|---|
| C1 | L3 compared with Bitwarden.app 2026.10.4 from /Applications | CFBundleShortVersionString = 2026.10.4 | holds | PlistBuddy |
| C2 | L9-27 feature table (items, actions, folders/favorites, org/collections, TOTP/history/re-prompt, generators, KDFs, 2FA, auto-lock, clipboard, attachments, passkeys, archive/Send/import/export/SSO/Touch ID/browser) | Every "yes"/"no" on the BitwardenCUI side checked in the source and, where possible, live (see R6-R17, R33-R35). Rows needing a live fixture (favorites rename, attachment listing, passkey preserved-on-edit) are code-verified only | holds (mix live/code) | rows R6-R17, R33-R35 |
| C3 | L40 du -sh = 1.8 MB | Debug bundle on disk is 6.9 MB; release size needs a ReleaseSafe build | unverifiable | `qa/logs/docs/app-bundle.txt` |
| C4 | L41 Bitwarden.app 1.0 GB | du -sh /Applications/Bitwarden.app = 1.0G | holds | shell |
| C5 | L52 login screen: time to window 149/154/163 ms (sw), 198-217 ms (GL), 570-652 ms (Bitwarden.app) | Needs launches of visible windows / CGWindowList timing; the display belongs to the Lead | unverifiable | - |
| C6 | L52-54 login-screen memory 46.8-47.1 MB (sw), 129.3-142.5 MB (GL), 302.8-304.2 MB (Bitwarden.app); idle CPU 0.30-1.70 % | Measurement on ReleaseSafe + visible windows | unverifiable | - |
| C7 | L65-67 unlocked 1019 items: 54.7/65.7/65.9 MB (sw), 138.3/151.5 MB (GL), 414.8/415.7/424.6 MB (Bitwarden.app) | Same; a release build and visible window are needed | unverifiable | - |
| C8 | L79 earlier build without the mmap change: 59-147 MB, malloc kept the Argon2id area | Historical measurement | unverifiable | - |
| C9 | L81 IOSurface buffers are 12.1 MB each, explaining the spread | Would need surface inspection of a visible window | unverifiable | - |

## CLI generator claims (README L31, L63-68)

Reference: `bw generate` (official CLI 2026.10.1 on this Mac) and Bitwarden's documented rules.

| # | Claim | How checked | Verdict | Evidence |
|---|---|---|---|---|
| G1 | bwcui generate --length N; lengths clamp to 5..128 | 0/1/4 -> 5 chars; 5,6,20,64,128 exact; 129/200 -> 128. bw: minimum 5 too, but bw has **no** upper clamp (129/200 accepted) - bwcui is stricter, matching its UI slider (5..128) | holds | `qa/logs/docs/generator.txt` |
| G2 | Enabled classes always contribute a minimum (one of each enabled class) | 400 random 20-char passwords: every one has upper, lower, digit and special; charset exactly A-Z a-z 0-9 !@#$%^&*; nothing else | holds | `qa/logs/docs/generator.txt` |
| G3 | Avoid-ambiguous set | Library set (GUI option only): removes I, O, l, 0, 1. The bw --ambiguous output set is exactly the same (23456789 + 24 upper + 24 lower) | holds (code, set compared) | `src/generator.zig`, bw output |
| G4 | --passphrase --words N: clamp 3..20 | 0/1/2 -> 3 words, 4 -> 4, 20 -> 20, 21/100 -> 20; default 6. bw clamps the minimum at 3 but accepts 21/30 words - bwcui's upper clamp matches its UI (3..20) | holds | `qa/logs/docs/generator.txt` |
| G5 | Separator, capitalize, include-number | Library defaults: "-", false, false; the CLI exposes none of them (passes defaults); the GUI exposes all three; include-number inserts one digit after a random word | holds (code) | `src/generator.zig`, `src/cli.zig` |
| G6 | Passphrases come from the EFF large wordlist | `src/eff_large_wordlist.txt` has 7776 unique entries (3-9 chars) and matches the EFF list (abacus, abdomen ... zoology, zoom; includes the 4 hyphenated entries); 300 generated phrases use only words from it; README's sample words are all present | holds | `qa/logs/docs/generator.txt` |
| G7 | Randomness source | arc4random_uniform (kernel CSPRNG, unbiased) with Fisher-Yates for the class slots | holds (code) | `src/generator.zig` |

## TOTP claims (README L21 "TOTP codes")

| # | Claim | How checked | Verdict | Evidence |
|---|---|---|---|---|
| T1 | RFC 6238 codes (SHA1/SHA256/SHA512) | Unit test carries the RFC Appendix B vectors at 8 digits. Independently: items with SHA1 6-digit, SHA256 8-digit and a custom period 60 compared with a Python HMAC implementation - all matched | holds | `qa/logs/docs/totp.txt`, `src/totp.zig` |
| T2 | otpauth:// URI parsing (algorithm, digits, period, issuer) | URIs with algorithm=SHA256, digits=8, period=60 and issuer= parsed and computed as expected; percent decoding; missing secret -> InvalidTotp | holds | `qa/logs/docs/totp.txt` |
| T3 | Steam 5-character format | steam://JBSWY3DPEHPK3PXP gave a 5-char code matching the independent Steam-alphabet implementation (twice, different periods) | holds | `qa/logs/docs/totp.txt` |
| T4 | Remaining-time countdown | The number shown is right (remaining() uses the real period); **the ring around it is drawn as a fraction of 30 s regardless of the period** - measured 216 deg (0.60 of the circle) where the true fraction for a 60 s period at 18 s left is 0.30 | **wrong (UI)** - finding 004 | `qa/scen/docs/ring-fraction.py`, `tmp/docs/shots-totp/04-login-item.png` |
| T5 | Garbage seeds / keys | GUI shows "Invalid authenticator key" and keeps working (screenshot); the CLI exits 1 with a raw error: InvalidTotp (finding 003). An item with no TOTP -> "item has no TOTP" | holds (behaviour), message reported | `qa/logs/docs/totp.txt` |
| T6 | Codes regenerate as the period rolls over | The GUI requests a wakeup every 1 s while a TOTP row is shown; the CLI computes at request time | holds (code) | `src/gui/vault_view.zig` |

## Robustness results (not doc claims; findings filed separately)

| # | Check | Result | Evidence |
|---|---|---|---|
| X1 | 3000-item vault (3011 items): CLI sync / dump / dump-cached / totp timings | Worst case 1.0-1.2 s for sync and dump, 2-5x the 11-item baselines; no quadratic blow-up, no OOM; peak RSS 53.9 MB for a full dump | `qa/logs/docs/perf-small.txt`, `qa/logs/docs/perf-large.txt` |
| X2 | Corrupt account.json (truncated, {}, null, [], unknown KDF, missing protectedUserKey, mode 000) | CLI refuses with "not logged in"; unknown extra fields still load; the hidden GUI shows the login screen (fails closed), no crash | `qa/logs/docs/store-matrix.txt` |
| X3 | Corrupt/truncated/garbage vault.json (online and offline) | Online: the next sync replaces it. Offline: the CLI reports a network failure rather than crashing; the GUI unlocks and shows "No vault data / The vault could not be loaded" plus a "Failed: Network" toast | `qa/logs/docs/store-matrix.txt`, OCR `tmp/docs/shots-vault-bad/02-vault.png` |
| X4 | settings.json with out-of-set/corrupt values | Values clamped (lock 0..1440, clipboard 0..3600, theme 0..2, renderer 0..1); garbage JSON falls back to defaults; neither binary crashes | `qa/logs/docs/store-matrix.txt`, `tmp/docs/shots-settings-bad/` |
| X5 | missing home, BWCUI_HOME a regular file, read-only home, empty BWCUI_HOME | Missing dir is created 0700; file -> `error: NotDir`; read-only -> "not logged in"; empty value -> `error: BadPathName` (finding 007) | `qa/logs/docs/store-matrix.txt` |
| X6 | Item/folder names: empty, spaces, 200 chars, newline/tab, emoji, "/" in folder, duplicate folders | Server-side 422 for an empty name via CLI; spaces-only name renders as a blank row; newline breaks the row into 3 lines; long names truncate with an ellipsis; empty/slash/duplicate folder names accepted (finding 005/006) | OCR logs under `tmp/docs/shots-live/`, `tmp/docs/shots-long/`, `tmp/docs/shots-newline/` |

## Summary

- Audited claims: 38 README + 28 SECURITY + 9 COMPARISON + 7 generator + 6 TOTP = **88 rows**
  (plus 6 robustness rows X1-X6 that are not doc claims).
- Verdicts: **holds 75** (36 plain, 23 code-only, the rest narrowed to a sub-claim), **stale 1**
  (R3: README "24 checks through the window"; the suite has 26 check sites - "21 CLI checks" is
  exact), **wrong 1** (T4: the TOTP countdown ring - a UI defect implied by the TOTP feature row),
  **unverifiable 11** (R5, R18-R20, C3, C5-C9: release-build bundle size/memory/CPU/time-to-window
  figures, and S22, the interactive keychain trust test - all need a ReleaseSafe build, a visible
  window, or keychain password prompts, which this QA stream may not do).
- No documented claim is outright wrong in its own words. The docs' weak spot is the quantitative
  footprint numbers, which cannot be reproduced without building ReleaseSafe (Lead-owned) and
  measuring visible windows.
- Product defects found while auditing are filed as qa/reports/docs/001-007. The most serious is
  001 (CLI stdout truncates files opened in append mode), then 002 (CLI panics on a negative or
  oversized item type).
- Product defects found while auditing are filed as qa/reports/docs/001-... to 007-.... The most serious is 001 (CLI stdout truncates files opened in append mode), then 002 (CLI panics on a negative/oversized item type).
