# Spoor brand assets

Everything here (and the icons in `spoor/web/static/`) is generated from one source image by
`scripts/build_brand_assets.py`. Edit the source or the script, never the outputs by hand.

| File | What it is | Used by |
|---|---|---|
| `spoor-logo-source.png` | Original artwork: lizard + "Spoor" wordmark on near-black (#070707). | The build script |
| `spoor-lockup.png` | Lizard + wordmark, tightly cropped, 1200 px wide, original black background. | README (light mode), docs, slides |
| `spoor-lockup-transparent.png` | Same with the background removed. | README (dark mode), anything on a dark background |
| `spoor-mark.png` | The lizard alone, centred on a transparent 1024 px square. | Avatars, social cards |

Generated into `spoor/web/static/` for the web UI:

| File | Notes |
|---|---|
| `favicon.ico` (16, 32, 48), `favicon-32.png` | The **head only**: the full side-on lizard is an unreadable smear at these sizes. |
| `apple-touch-icon.png` (180), `icon-192.png`, `icon-512.png` | Head and jaw on a solid #0F1115 tile; PWA icons keep the art in the maskable safe zone. |
| `site.webmanifest` | Name "Spoor", theme and background #0F1115. |
| `logo-sidebar.png` / `-light.png` | Lockup at 2x its 28 px CSS height. The `-light` twin has a dark wordmark for the light theme. |
| `logo-lockup.png` / `-light.png` | Lockup at 2x its 48 px CSS height, for the setup wizard and sign-in page. |
| `logo-mark.png` | The lizard at 2x its 28 px CSS height, for the mobile header. |

## Regenerating

```bash
pip install -e '.[dev]'   # Pillow is a dev-only dependency; the Docker image doesn't need it
python scripts/build_brand_assets.py
git status                # the output is deterministic: no changes unless the inputs changed
```

## How the background is removed

The lizard's body is dark charcoal, only a few levels brighter than the background, so a global
"make dark pixels transparent" threshold would eat it. The script instead:

1. Flood-fills from the image edges through pixels within a small tolerance of the background.
   Large *enclosed* regions are removed too, but only when they are as flat as the background
   (letter counters, the gap under the belly). The black pupil is darker detail, not flat
   background, so it stays.
2. Cleans the silhouette with a small opening (drops dim 1-2 px specks) and a closing (fills
   notches with pixels slightly brighter than the background, i.e. body shading).
3. Gives a 2 px ring along the edge partial alpha and un-mixes the background colour from it,
   so edges stay smooth on white, grey or dark backdrops.

Small icons also lift the head's charcoal greys a little so the shape survives on a dark tile.
