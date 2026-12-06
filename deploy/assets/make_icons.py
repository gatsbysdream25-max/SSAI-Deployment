#!/usr/bin/env python3
"""Draw the SSAI icon (the shield in a ring with "SSAI" across it) at every size it is used, from one drawing.

    pip install pillow        (a tool for whoever changes the icon; SwarmSentinel itself does not need it)
    python3 deploy/assets/make_icons.py

Writes:
    deploy/assets/ssai-logo.png    128 px: the Linux menu and Desktop launcher (deploy/install.sh)
    deploy/assets/ssai.ico         16-256 px: the Windows agent's .exe and its Desktop and Start menu shortcuts
    backend/static/ssai-logo.png   128 px: the dashboard
    backend/static/favicon.ico     16-48 px: the browser tab

Why this exists (beta feedback, 2026-12-06): the "SSAI" text on the Desktop icon sat low, over the shield's point,
instead of in the middle. The icon was a hand-made picture with no source, so it could only be fixed by redrawing it. It
is now drawn here at 8x and scaled down for each size, with the text centred on the shield by measuring the text itself
(a font's own box includes space above the letters, which is what pushed it off centre). Same colours and shapes as before.
"""
import os
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCALE = 8                       # draw at 8 x 128 = 1024 px, then scale down
S = 128 * SCALE

NAVY = (10, 10, 26)
CYAN = (0, 240, 252)
BLUE = (10, 132, 255)
SHADOW = (7, 86, 100)

# The shield, in 128-px units (traced from the earlier icon): point at the top, straight sides, long taper to the bottom.
SHIELD = [(64, 13), (100, 31), (100, 61), (64, 111), (28, 61), (28, 31)]
FONTS = ("DejaVuSansMono-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
         "/Library/Fonts/DejaVuSansMono-Bold.ttf", "C:/Windows/Fonts/consolab.ttf")
TEXT = "SSAI"
TEXT_WIDTH = 55                 # px at 128, as before (x 36..90)
TEXT_HEIGHT_STRETCH = 1.12      # the earlier letters were a little taller than this font's (18 px high, 55 wide)


def font_for_width(width_px):
    for name in FONTS:
        try:
            ImageFont.truetype(name, 10)
        except OSError:
            continue
        size = 10
        while True:
            f = ImageFont.truetype(name, size + 2)
            box = f.getbbox(TEXT)
            if box[2] - box[0] > width_px:
                return ImageFont.truetype(name, size)
            size += 2
    sys.exit("no bold monospace font found (install fonts-dejavu-core, or add one to FONTS)")


def draw() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    ring = 3 * SCALE
    d.ellipse((0, 0, S - 1, S - 1), fill=CYAN + (180,))                  # the ring ...
    d.ellipse((ring, ring, S - 1 - ring, S - 1 - ring), fill=NAVY + (255,))   # ... and the disc inside it

    # The shield is a see-through panel (as before), so cut it out of the disc and fill it at alpha 180.
    shield = [(x * SCALE, y * SCALE) for x, y in SHIELD]
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).polygon(shield, fill=255)
    panel = Image.new("RGBA", (S, S), NAVY + (180,))
    img.paste(panel, (0, 0), mask)
    d.line(shield + [shield[0]], fill=BLUE + (220,), width=SCALE, joint="curve")

    # The text: heavy and a little tall, like the earlier icon, on its own layer. It is then cropped to its own ink and
    # placed by that ink's centre on the shield's centre (a font's box includes space above the letters).
    font = font_for_width(TEXT_WIDTH * SCALE)
    stroke = SCALE * 3 // 4
    layer = Image.new("L", (S, S), 0)
    ImageDraw.Draw(layer).text((S // 8, S // 4), TEXT, font=font, fill=255, stroke_width=stroke, stroke_fill=255)
    ink = layer.crop(layer.getbbox())
    ink = ink.resize((TEXT_WIDTH * SCALE, round(ink.height * TEXT_HEIGHT_STRETCH * TEXT_WIDTH * SCALE / ink.width)),
                     Image.LANCZOS)
    xs = [x for x, _ in SHIELD]
    ys = [y for _, y in SHIELD]
    cx, cy = (min(xs) + max(xs)) / 2 * SCALE, (min(ys) + max(ys)) / 2 * SCALE
    pos = (round(cx - ink.width / 2), round(cy - ink.height / 2))
    shadow = Image.new("L", (S, S), 0)
    shadow.paste(ink, (pos[0] + SCALE, pos[1] + SCALE))
    shadow = shadow.filter(ImageFilter.GaussianBlur(SCALE)).point(lambda v: v * 200 // 255)
    img.paste(Image.new("RGBA", (S, S), SHADOW + (255,)), (0, 0), shadow)
    text = Image.new("L", (S, S), 0)
    text.paste(ink, pos)
    img.paste(Image.new("RGBA", (S, S), CYAN + (255,)), (0, 0), text)
    return img


def at(img: Image.Image, size: int) -> Image.Image:
    return img.resize((size, size), Image.LANCZOS)


def main():
    big = draw()
    png = at(big, 128)
    for path in ("deploy/assets/ssai-logo.png", "backend/static/ssai-logo.png"):
        png.save(os.path.join(ROOT, path), optimize=True)
        print("wrote", path)
    at(big, 256).save(os.path.join(ROOT, "deploy/assets/ssai.ico"),
                      sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
    print("wrote deploy/assets/ssai.ico")
    at(big, 48).save(os.path.join(ROOT, "backend/static/favicon.ico"), sizes=[(16, 16), (32, 32), (48, 48)])
    print("wrote backend/static/favicon.ico")


if __name__ == "__main__":
    main()
