#!/usr/bin/env python3
"""Draw the README's animated terminal (and its still last frame) with Pillow.

The transcript is copied from the CI job that runs the README's Quickstart;
long lines are cut with an ellipsis, nothing is added. Needs Pillow and the
macOS Menlo font (set FONT to use another monospace font).
"""
import os
import pathlib

from PIL import Image, ImageDraw, ImageFont

HERE = pathlib.Path(__file__).resolve().parent
FONT = os.environ.get("FONT", "/System/Library/Fonts/Menlo.ttc")
W, LINE, ROWS, TOP = 1200, 27, 15, 62
H = TOP + ROWS * LINE + 18
BG, BAR, FG, DIM = "#0b0f19", "#151b2b", "#e6e9f0", "#7d879c"
GREEN, BLUE, CYAN, AMBER, VIOLET = "#30d158", "#2997ff", "#64d2ff", "#ff9f0a", "#bf5af2"
NAME, TITLE = "netra-quickstart", "netra: the README quickstart on a kind cluster"


def out(text, colour=FG):
    return ("out", text, colour)


def cmd(text):
    return ("cmd", text, FG)


def pause(ms):
    return ("pause", str(ms), None)


SCRIPT = [
    cmd("git clone https://github.com/zyvorai/zyvor-netra.git && cd zyvor-netra"),
    cmd("helm upgrade --install netra ./helm/netra --namespace netra-system --create-namespace \\"),
    cmd('  --set auth.apiKey="$(openssl rand -hex 32)" --set auth.agentKey="$(openssl rand -hex 32)"'),
    out('Release "netra" does not exist. Installing it now.', DIM),
    out("NAME: netra"),
    out("NAMESPACE: netra-system"),
    out("STATUS: deployed", GREEN),
    out("  TLS: ENABLED (default) — self-signed cert kept in the netra-tls Secret …", CYAN),
    out("  Listen: https://netra.netra-system.svc:30870", CYAN),
    pause(900),
    cmd("kubectl -n netra-system rollout status deploy/netra --timeout=5m"),
    out('Waiting for deployment "netra" rollout to finish: 0 of 1 updated replicas are available...', DIM),
    out('deployment "netra" successfully rolled out', GREEN),
    cmd("kubectl -n netra-system port-forward svc/netra 30870:30870"),
    pause(700),
    out("# Now open https://127.0.0.1:30870 and sign in as admin.", DIM),
]


def main():
    font = ImageFont.truetype(FONT, 18)
    bold = ImageFont.truetype(FONT, 18, index=1)

    def draw(lines, cursor=False):
        im = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(im)
        d.rectangle([0, 0, W, 44], fill=BAR)
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
            d.ellipse([20 + i * 24, 15, 34 + i * 24, 29], fill=c)
        d.text((W / 2, 22), TITLE, font=font, fill=DIM, anchor="mm")
        visible = lines[-ROWS:]
        for i, (text, colour) in enumerate(visible):
            y = TOP + i * LINE
            if text.startswith("$ "):
                d.text((24, y), "$", font=bold, fill=GREEN)
                d.text((46, y), text[2:], font=bold, fill=FG)
            else:
                d.text((24, y), text, font=font, fill=colour)
        if cursor and visible:
            x = 24 + d.textlength(visible[-1][0], font=bold) + 3
            y = TOP + (len(visible) - 1) * LINE
            d.rectangle([x, y + 1, x + 10, y + 21], fill=FG)
        return im

    frames, times, done = [], [], []

    def add(image, ms):
        frames.append(image)
        times.append(ms)

    for kind, text, colour in SCRIPT:
        if kind == "cmd":  # typed
            prefix = "  " if text.startswith("  ") else "$ "
            body = text[2:] if prefix == "  " else text
            for n in range(0, len(body) + 1, 4):
                add(draw(done + [(prefix + body[:n], FG)], cursor=True), 55)
            done.append((prefix + body, FG))
            add(draw(done, cursor=True), 350)
        elif kind == "out":
            done.append((text, colour))
            add(draw(done), 140)
        else:  # pause
            add(draw(done), int(text))
    times[-1] = 5000
    palette = frames[-1].quantize(colors=64)
    small = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    small[0].save(HERE / f"{NAME}.gif", save_all=True, append_images=small[1:], duration=times, loop=0, optimize=True)
    frames[-1].save(HERE / f"{NAME}-still.png", optimize=True)
    for suffix in (".gif", "-still.png"):
        print(NAME + suffix, f"{(HERE / (NAME + suffix)).stat().st_size / 1e6:.2f} MB")


if __name__ == "__main__":
    main()
