/* The software renderer's per-buffer records (vendor/cui patch): frames
 * rendered incrementally into alternating buffers must equal a full render.
 * Each case fails if one piece of the bookkeeping is removed:
 *   alternate  - one shared record for all buffers (stock CUI)
 *   texture    - a texture changed under unchanged geometry reaches the
 *                buffer that was not drawn into at the time (pend)
 *   forget     - a buffer reallocated at a known address is repainted whole
 *   reshape    - a buffer of another width (tile grid) is not patched with
 *                tiles marked on the other grid
 * Run by `zig build test`. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cui/cui.h"
#include "cui/cui_render.h"

enum { W = 320, H = 200, S = 2, PW = W * S, PH = H * S };

static cui_ctx *ui;
static cui_sw_renderer *sw;
static cui_renderer_iface iface;
static cui_texture tex;
static int counter, failures;
static uint8_t ref[PW * PH * 4];

static void fill_tex(uint8_t shade) {
    static uint8_t px[16 * 16 * 4];
    for (int i = 0; i < 16 * 16; i++) { px[i * 4] = shade; px[i * 4 + 1] = (uint8_t)(255 - shade); px[i * 4 + 2] = 40; px[i * 4 + 3] = 255; }
    iface.texture_update(iface.user, tex, 0, 0, 16, 16, px, 16 * 4);
}

static const cui_draw_data *frame(int w, int h) {
    cui_set_viewport(ui, (float)w, (float)h, S);
    cui_begin_frame(ui, 1.0f / 60);
    char buf[32];
    snprintf(buf, sizeof buf, "count %d", counter);
    cui_label(ui, buf);
    cui_image_ex(ui, tex, &(cui_image_opts){ .width = CUI_PX(48), .height = CUI_PX(48) });
    cui_end_frame(ui);
    return cui_get_draw_data(ui);
}

/* render into px incrementally and compare with a full render */
static void check(const char *what, uint8_t *px, int w, int h) {
    const cui_draw_data *dd = frame(w, h);
    int pw = w * S, ph = h * S;
    cui_sw_render(sw, dd, px, pw, ph, pw * 4, CUI_SW_BGRA);
    cui_sw_render_reference(sw, dd, ref, pw, ph, pw * 4, CUI_SW_BGRA);
    int rows = 0;
    for (int r = 0; r < ph; r++) if (memcmp(px + (size_t)r * pw * 4, ref + (size_t)r * pw * 4, (size_t)pw * 4)) rows++;
    printf("%-4s %s (%d rows differ)\n", rows ? "FAIL" : "ok", what, rows);
    if (rows) failures++;
}

int main(void) {
    ui = cui_create(&(cui_ctx_desc){ .theme = CUI_THEME_LIGHT });
    sw = cui_sw_create();
    cui_sw_set_incremental(sw, true);
    iface = cui_sw_iface(sw);
    cui_set_renderer(ui, &iface);
    uint8_t *a = calloc(PW * PH, 4), *b = calloc(PW * PH, 4);
    tex = cui_image_create(ui, 16, 16, NULL);
    fill_tex(10);

    /* alternate: two buffers, each one frame behind the other */
    check("alternate: first frame into A", a, W, H);
    check("alternate: first frame into B", b, W, H);
    for (int i = 0; i < 4; i++) {
        counter++;
        check(i % 2 ? "alternate: changed frame into B" : "alternate: changed frame into A", i % 2 ? b : a, W, H);
    }

    /* texture: pixels change, geometry does not; drawn into A, then B */
    fill_tex(200);
    check("texture: A after the texture changed", a, W, H);
    check("texture: B, which missed the change", b, W, H);

    /* forget: A's memory reused for a new buffer (contents undefined) */
    check("forget: A up to date", a, W, H);
    memset(a, 0x5a, (size_t)PW * PH * 4);
    cui_sw_forget(sw, a);
    check("forget: A after reallocation", a, W, H);

    /* reshape: the same memory drawn narrower (another tile grid) while a
     * texture changes, then B at full size, then A back at full size */
    check("reshape: B up to date", b, W, H);
    fill_tex(90);
    check("reshape: A narrower, texture changed", a, W - 72, H);
    check("reshape: B, which missed the change", b, W, H);
    counter++;
    check("reshape: A back at full size", a, W, H);

    cui_image_destroy(ui, tex);
    cui_destroy(ui);
    cui_sw_destroy(sw);
    free(a); free(b);
    printf("%s\n", failures ? "sw_targets: FAIL" : "sw_targets: ok");
    return failures ? 1 : 0;
}
