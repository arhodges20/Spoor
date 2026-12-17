#!/usr/bin/env python3
"""Build Spoor's brand assets from the source logo.

    pip install -e '.[dev]'           # Pillow is a dev-only dependency
    python scripts/build_brand_assets.py

Reads  assets/brand/spoor-logo-source.png (lizard + "Spoor" wordmark on near-black) and writes
committed outputs to assets/brand/ and spoor/web/static/. The output is deterministic, so
running it again reproduces the committed files byte for byte (a test checks the icons exist;
CI does not need Pillow).

Background removal: the lizard's body is dark charcoal, very close to the background, so a
global colour threshold would eat it. Instead we flood-fill from the image edges through
pixels within a small tolerance of the background, so only background *connected to the
border* is removed. Then we soften a 2-pixel ring along the silhouette and un-mix the
background colour from those pixels so edges stay smooth on any backdrop.
"""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path

from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "assets" / "brand" / "spoor-logo-source.png"
BRAND = ROOT / "assets" / "brand"
STATIC = ROOT / "spoor" / "web" / "static"

APP_BG = (0x0F, 0x11, 0x15)  # --bg in spoor.css
LIGHT_TEXT = (0x12, 0x14, 0x1A)  # wordmark colour for the light theme

BG_LEVEL = 7  # the source background is a flat (7, 7, 7)
BG_TOLERANCE = 12  # a pixel is background-like if its brightest channel is <= this
ENCLOSED_MIN = 150  # enclosed flat dark regions at least this big (px) are background too
SPECK_MAX = 22  # edge whiskers removed by the opening are dropped only if this dim
SHADE_MIN = 9  # notch pixels at least this bright are body shading, not background
EDGE_RING = 2  # pixels along the silhouette that get soft (partial) alpha
MIN_ISLAND = 40  # foreground specks smaller than this (px) are compression noise
WORDMARK_X = 862  # in source pixels: the wordmark starts here ...
GROUND_Y = 368  # ... and everything below this row (the lizard's shadow line) is lizard

# Icon crops, in source pixels. At 16-48 px the full side-on lizard is an unreadable smear
# (see assets/brand/README.md), so icons use the head: its orange crest and eye still read.
HEAD_TIGHT = (700, 200, 840, 310)  # 16 and 32 px: head only, as large as possible
HEAD_BOX = (676, 196, 846, 318)  # 48 px and up: head with the jaw
# The charcoal head almost vanishes on a dark tile, so icons lift its greys a little
# (v -> 28 + 1.5 v). Saturated colours (the orange) are untouched.
ICON_LIFT = (28, 1.5)


# --------------------------------------------------------------------------- matting
def _components(mask: list[list[bool]], w: int, h: int):
    """Yield (pixels, touches_border) for each 4-connected True region of `mask`."""
    seen = [[False] * w for _ in range(h)]
    for y in range(h):
        for x in range(w):
            if not mask[y][x] or seen[y][x]:
                continue
            pts, border, queue = [], False, deque([(x, y)])
            seen[y][x] = True
            while queue:
                cx, cy = queue.popleft()
                pts.append((cx, cy))
                border = border or cx in (0, w - 1) or cy in (0, h - 1)
                for nx, ny in ((cx + 1, cy), (cx - 1, cy), (cx, cy + 1), (cx, cy - 1)):
                    if 0 <= nx < w and 0 <= ny < h and mask[ny][nx] and not seen[ny][nx]:
                        seen[ny][nx] = True
                        queue.append((nx, ny))
            yield pts, border


def remove_background(img: Image.Image) -> Image.Image:
    """Return an RGBA copy with the background made transparent."""
    rgb = img.convert("RGB")
    w, h = rgb.size
    data = rgb.load()
    bright = [[max(data[x, y]) for x in range(w)] for y in range(h)]
    dark = [[v <= BG_TOLERANCE for v in row] for row in bright]
    bg = [[False] * w for _ in range(h)]

    # 1. Background = dark regions connected to the image border (a flood fill from the
    #    edges), plus large enclosed dark regions that are as flat as the background itself
    #    (letter counters, the gap under the belly). Dark *details* of the art, like the
    #    pupil, are smaller or slightly brighter and noisier, so they stay.
    for pts, border in _components(dark, w, h):
        vals = [bright[y][x] for x, y in pts]
        mean = sum(vals) / len(vals)
        flat = sum(v <= BG_LEVEL + 1 for v in vals) / len(vals)
        if border or (len(pts) >= ENCLOSED_MIN and mean <= BG_LEVEL + 0.5 and flat >= 0.6):
            for x, y in pts:
                bg[y][x] = True

    # 2. Clean the silhouette: an opening (erode, then dilate) of the foreground removes
    #    specks and 1-2 px whiskers of compression noise. Only *dim* pixels are dropped, so
    #    thin but solid details (claws, the shadow line) survive.
    fg = Image.frombytes(
        "L", (w, h), bytes(0 if bg[y][x] else 255 for y in range(h) for x in range(w))
    )
    opened = fg.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.MaxFilter(3)).load()
    for y in range(h):
        for x in range(w):
            if not bg[y][x] and not opened[x, y] and bright[y][x] <= SPECK_MAX:
                bg[y][x] = True

    # 3. Fill small notches the fill bit into the dark body: a closing (dilate, then erode)
    #    of the foreground, accepting only pixels a little brighter than the flat background.
    #    Real gaps (between toes, under the belly) are flat background and stay transparent.
    fg = Image.frombytes(
        "L", (w, h), bytes(0 if bg[y][x] else 255 for y in range(h) for x in range(w))
    )
    closed = fg.filter(ImageFilter.MaxFilter(5)).filter(ImageFilter.MinFilter(5)).load()
    for y in range(h):
        for x in range(w):
            if bg[y][x] and closed[x, y] and bright[y][x] >= SHADE_MIN:
                bg[y][x] = False

    # 4. Drop tiny foreground islands left in the background.
    for pts, _ in _components([[not v for v in row] for row in bg], w, h):
        if len(pts) < MIN_ISLAND:
            for x, y in pts:
                bg[y][x] = True

    # 5. Distance (in px, 4-neighbour) from each foreground pixel to the background.
    dist = [[0 if bg[y][x] else EDGE_RING + 1 for x in range(w)] for y in range(h)]
    for step in range(1, EDGE_RING + 1):
        for y in range(h):
            for x in range(w):
                if dist[y][x] > step and any(
                    0 <= nx < w and 0 <= ny < h and dist[ny][nx] == step - 1
                    for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1))
                ):
                    dist[y][x] = step

    # 6. Alpha: 0 for background, 1 for the interior, and for the edge ring an estimate of
    #    coverage from how far the pixel is from the background towards its solid neighbours.
    bgc = _background_colour(data, bg, w, h)
    out = Image.new("RGBA", (w, h))
    op = out.load()
    for y in range(h):
        for x in range(w):
            if bg[y][x]:
                op[x, y] = (0, 0, 0, 0)
                continue
            r, g, b = data[x, y]
            if dist[y][x] > EDGE_RING:
                op[x, y] = (r, g, b, 255)
                continue
            ref = _solid_neighbour(data, dist, x, y, w, h)
            span = max(ref) - max(bgc)
            a = 1.0 if span <= 0 else min(1.0, max(0.0, (max(r, g, b) - max(bgc)) / span))
            a = max(a, 0.15)  # never fully drop a pixel the fill kept
            # Un-mix the background: P = a*F + (1-a)*B  =>  F = (P - (1-a)*B) / a
            f = tuple(
                min(255, max(0, round((c - (1 - a) * cb) / a)))
                for c, cb in zip((r, g, b), bgc, strict=True)
            )
            op[x, y] = (*f, round(a * 255))
    return out


def _background_colour(data, bg, w, h) -> tuple[int, int, int]:
    samples = [data[x, y] for y in range(0, h, 7) for x in range(0, w, 7) if bg[y][x]]
    n = len(samples) or 1
    return tuple(round(sum(s[i] for s in samples) / n) for i in range(3))


def _solid_neighbour(data, dist, x, y, w, h) -> tuple[int, int, int]:
    """Brightest interior pixel within 3 px: our guess at the pixel's true colour."""
    best = data[x, y]
    for dy in range(-3, 4):
        for dx in range(-3, 4):
            nx, ny = x + dx, y + dy
            inside = 0 <= nx < w and 0 <= ny < h and dist[ny][nx] > EDGE_RING
            if inside and max(data[nx, ny]) > max(best):
                best = data[nx, ny]
    return best


# --------------------------------------------------------------------------- helpers
def bbox(img: Image.Image) -> tuple[int, int, int, int]:
    box = img.getchannel("A").point(lambda a: 255 if a > 24 else 0).getbbox()
    assert box, "empty image"
    return box


def resize(img: Image.Image, size: tuple[int, int]) -> Image.Image:
    """High-quality resize; RGBA goes through premultiplied alpha so edges don't darken."""
    if img.mode == "RGBA":
        return img.convert("RGBa").resize(size, Image.Resampling.LANCZOS).convert("RGBA")
    return img.resize(size, Image.Resampling.LANCZOS)


def fit_width(img: Image.Image, width: int) -> Image.Image:
    return resize(img, (width, round(img.height * width / img.width)))


def fit_height(img: Image.Image, height: int) -> Image.Image:
    return resize(img, (round(img.width * height / img.height), height))


def pad(box, amount, limit) -> tuple[int, int, int, int]:
    x0, y0, x1, y1 = box
    return (
        max(0, x0 - amount),
        max(0, y0 - amount),
        min(limit[0], x1 + amount),
        min(limit[1], y1 + amount),
    )


def square(img: Image.Image, size: int, fill=(0, 0, 0, 0), margin: float = 0.08) -> Image.Image:
    """Centre `img` on a size x size canvas, scaled to fit inside the margin."""
    inner = round(size * (1 - 2 * margin))
    scale = inner / max(img.width, img.height)
    small = resize(img, (max(1, round(img.width * scale)), max(1, round(img.height * scale))))
    canvas = Image.new("RGBA", (size, size), fill)
    canvas.alpha_composite(small, ((size - small.width) // 2, (size - small.height) // 2))
    return canvas


def recolour_wordmark(img: Image.Image, colour: tuple[int, int, int], x_from: int) -> Image.Image:
    """Repaint the (white) wordmark in `colour`, keeping its alpha, for light backgrounds."""
    out = img.copy()
    px = out.load()
    for y in range(out.height):
        for x in range(x_from, out.width):
            r, g, b, a = px[x, y]
            if a:
                px[x, y] = (*colour, a)
    return out


def lift_greys(img: Image.Image, base: int, gain: float) -> Image.Image:
    """Brighten low-saturation pixels (the charcoal body) so small icons keep their shape."""
    out = img.copy()
    px = out.load()
    for y in range(out.height):
        for x in range(out.width):
            r, g, b, a = px[x, y]
            if a and max(r, g, b) - min(r, g, b) < 40:
                px[x, y] = tuple(min(255, round(base + c * gain)) for c in (r, g, b)) + (a,)
    return out


def split(rgba: Image.Image) -> tuple[Image.Image, Image.Image]:
    """Separate the lizard from the wordmark (the shadow line under the lizard stays with it)."""
    w, h = rgba.size
    lizard, word = rgba.copy(), rgba.copy()
    lp, wp = lizard.load(), word.load()
    for y in range(h):
        for x in range(w):
            if x >= WORDMARK_X and y < GROUND_Y:
                lp[x, y] = (0, 0, 0, 0)
            else:
                wp[x, y] = (0, 0, 0, 0)
    return lizard, word


def save(img: Image.Image, path: Path, **kw) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, optimize=True, **kw)
    print(f"  wrote {path.relative_to(ROOT)}  {img.size[0]}x{img.size[1]}")


# --------------------------------------------------------------------------- build
def build() -> None:
    src = Image.open(SRC).convert("RGB")
    print(f"source {SRC.relative_to(ROOT)}  {src.size[0]}x{src.size[1]}")
    rgba = remove_background(src)
    lizard, word = split(rgba)

    # Lockups (~1200 px wide, tightly cropped with a little breathing room).
    box = pad(bbox(rgba), 24, src.size)
    save(fit_width(src.crop(box), 1200), BRAND / "spoor-lockup.png")
    lockup_t = rgba.crop(box)
    save(fit_width(lockup_t, 1200), BRAND / "spoor-lockup-transparent.png")

    # Mark: the lizard alone, centred on a square.
    lz = lizard.crop(pad(bbox(lizard), 4, src.size))
    save(square(lz, 1024, margin=0.04), BRAND / "spoor-mark.png")

    # Icons: the head on the app background, so they read on light and dark browser tabs.
    def tile(size: int, margin: float = 0.06) -> Image.Image:
        crop = lift_greys(lizard.crop(HEAD_TIGHT if size <= 32 else HEAD_BOX), *ICON_LIFT)
        canvas = Image.new("RGBA", (size, size), (*APP_BG, 255))
        canvas.alpha_composite(square(crop, size, margin=margin))
        return canvas

    ico = [tile(s) for s in (16, 32, 48)]
    ico[-1].save(STATIC / "favicon.ico", sizes=[i.size for i in ico], append_images=ico[:-1])
    print("  wrote spoor/web/static/favicon.ico  16/32/48")
    save(tile(32), STATIC / "favicon-32.png")
    save(tile(180, margin=0.1).convert("RGB"), STATIC / "apple-touch-icon.png")
    # PWA icons keep the art inside the maskable safe zone (inner 80%).
    save(tile(192, margin=0.12), STATIC / "icon-192.png")
    save(tile(512, margin=0.12), STATIC / "icon-512.png")

    # In-app logos at 2x their CSS size: sidebar 28 px tall, wizard/login lockup 48 px tall,
    # mobile header mark 28 px tall. Light-theme variants repaint the white wordmark.
    tight = rgba.crop(bbox(rgba))
    word_x = WORDMARK_X - bbox(rgba)[0]
    for name, height in (("logo-sidebar", 56), ("logo-lockup", 96)):
        img = fit_height(tight, height)
        save(img, STATIC / f"{name}.png")
        x_from = round(word_x * height / tight.height)
        save(recolour_wordmark(img, LIGHT_TEXT, x_from), STATIC / f"{name}-light.png")
    save(fit_height(lizard.crop(bbox(lizard)), 56), STATIC / "logo-mark.png")

    manifest = {
        "name": "Spoor",
        "short_name": "Spoor",
        "description": "Self-hosted adversary simulator for homelab threat hunting.",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0F1115",
        "theme_color": "#0F1115",
        "icons": [
            {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {
                "src": "/static/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable",
            },
        ],
    }
    (STATIC / "site.webmanifest").write_text(json.dumps(manifest, indent=2) + "\n")
    print("  wrote spoor/web/static/site.webmanifest")


if __name__ == "__main__":
    build()
