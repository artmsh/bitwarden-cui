/* macOS services for the GUI that CUI does not cover: a clipboard that
 * keeps secrets out of clipboard managers and clears itself, Secure Event
 * Input, waking the UI loop from the worker thread, sleep/lock signals,
 * and the browser session for WebAuthn and Duo. */
#ifndef BWCUI_MACOS_H
#define BWCUI_MACOS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* After the CUI window exists: observers for sleep, screen lock and user
 * switch, and for quit and SIGTERM/SIGINT/SIGHUP (both run bwp_shutdown
 * before the process exits); the window becomes the anchor of browser
 * sessions. */
void bwp_init(void *nswindow);
/* On quit: secure input off, a pending clipboard clear runs now. Safe to
 * call more than once. */
void bwp_shutdown(void);

/* Pasteboard. Secrets are marked org.nspasteboard.ConcealedType (clipboard
 * managers skip them) and, when clear_after_seconds > 0, removed after that
 * long unless something else was copied meanwhile. */
void bwp_clipboard_set(const char *utf8, size_t len, bool secret, int clear_after_seconds);
/* Plain text on the pasteboard, or NULL; the copy is wiped on the next call
 * and by bwp_clipboard_forget. */
const char *bwp_clipboard_get(void);
void bwp_clipboard_forget(void);
/* On lock: a secret this app copied comes off the pasteboard now, whatever
 * its clear delay (also "never"); anything copied since is left alone. */
void bwp_clipboard_lock(void);
/* Test harness only: use the named private pasteboard instead of the
 * general one (NULL: back to general), and whether the board's current
 * contents carry the concealed (password) marker. */
void bwp_clipboard_use(const char *name);
bool bwp_clipboard_concealed(void);

/* Level-triggered: call every frame with whether a password field has focus. */
void bwp_secure_input(bool on);

void bwp_set_cursor(int cui_cursor);

/* Wake the UI loop (any thread). */
void bwp_wake(void);

enum { BWP_EV_SLEEP = 1, BWP_EV_SCREEN_LOCKED = 2, BWP_EV_SESSION_RESIGNED = 4, BWP_EV_CLOSE_BLOCKED = 8,
       /* the window became the key window (the user came back to it) */
       BWP_EV_FOCUSED = 16 };
/* Level-triggered, every frame: whether a form holds unsaved changes. While
 * it does, quit (Cmd-Q, the Dock) and closing the window are refused and
 * BWP_EV_CLOSE_BLOCKED is reported instead. Logout, power-off and signals
 * still end the app. */
void bwp_set_unsaved(bool unsaved);
bool bwp_unsaved(void);
/* Events since the last call (bit set of BWP_EV_*). */
uint32_t bwp_take_events(void);
/* Whether the window is the key window now. */
bool bwp_window_key(void);
/* Test harness only: report events as if they happened, and pretend the
 * window is key (1) or not (0); -1 goes back to asking AppKit. */
void bwp_test_post_events(uint32_t ev);
void bwp_test_force_key(int key);

/* An ISO-8601 UTC time as the server writes it ("2026-11-10T09:30:12.345Z")
 * in the Mac's locale and time zone, medium date and short time, as those
 * settings are now (a change to either takes effect at the next call).
 * Returns the length written to buf (NUL-terminated), 0 if iso does not parse. */
size_t bwp_format_date(const char *iso, size_t len, char *buf, size_t cap);

/* Browser session (ASWebAuthenticationSession) that ends on a URL with the
 * given scheme. One at a time. */
bool bwp_web_auth_start(const char *url, const char *callback_scheme, bool ephemeral);
enum { BWP_WEB_IDLE = 0, BWP_WEB_PENDING = 1, BWP_WEB_DONE = 2, BWP_WEB_CANCELED = 3, BWP_WEB_FAILED = 4 };
/* State; on DONE the callback URL is copied to buf (and the state resets to
 * IDLE), on FAILED the error text. */
int bwp_web_auth_poll(char *buf, size_t cap);
void bwp_web_auth_cancel(void);

void bwp_open_url(const char *url);

/* Emoji glyph for CUI (cui_platform_iface.draw_emoji), drawn by CoreText
 * with Apple Color Emoji into a px x px straight-alpha RGBA buffer. */
bool bwp_draw_emoji(const char *utf8, int len, int px, unsigned char *rgba);

/* Read-only mapping of a font file (pages load on demand and stay clean,
 * unlike reading the file into the heap). data is NULL on failure. */
typedef struct bwp_mapped { const void *data; size_t size; } bwp_mapped;
bwp_mapped bwp_map_font(const char *path);
#endif
