#!/usr/bin/env bash
# Render netra-hero-dark.html with its motion layer to netra-hero.gif (960x504, 4 s seamless loop).
# Needs Google Chrome and ffmpeg.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
N=48
for i in $(seq 0 $((N - 1))); do
  t=$(awk -v i="$i" -v n="$N" 'BEGIN{printf "%.6f", i/n}')
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1200,630 --screenshot="$TMP/$(printf '%03d' "$i").png" "file://$HERE/netra-hero-dark.html?t=$t" >/dev/null 2>&1
done
ffmpeg -loglevel error -y -framerate 12 -i "$TMP/%03d.png" \
  -vf "scale=960:504:flags=lanczos,split[a][b];[a]palettegen=max_colors=192:stats_mode=full[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
  -loop 0 "$HERE/netra-hero.gif"
echo "wrote docs/social/netra-hero.gif"
