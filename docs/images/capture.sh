#!/bin/zsh
# Screenshots for the README and docs, rendered by the real GUI code in the
# headless harness (bwcui-harness shots) from the PBKDF2 fixture account on
# the test server (tests/fixtures). Light theme, 2x (HARNESS_THEME=dark for dark).
#
#   SECRETSPEC_REASON="bitwarden-cui screenshots" secretspec run --profile default -- docs/images/capture.sh
set -euo pipefail
root=${0:A:h:h:h}
tmp=$root/tmp/capture; rm -rf $tmp; mkdir -p $tmp
(cd $root && zig build -Doptimize=ReleaseSafe && zig build cli -Doptimize=ReleaseSafe)
for theme in light; do
  home=$tmp/home-$theme; mkdir -p $tmp/$theme
  BWCUI_HOME=$home BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD $root/zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
  printf %s "$BWCUI_TEST_PASSWORD" | env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$home HARNESS_THEME=$theme \
    $root/zig-out/bin/bwcui-harness shots $tmp/$theme >/dev/null 2>&1
done
# 8-bit palette PNGs: these flat UI shots lose nothing visible
cp_q() { magick $1 -strip +dither -colors 256 PNG8:$2 }
cp_q $tmp/light/04-login-item.png $root/docs/images/vault-item.png
ls -l $root/docs/images/*.png
