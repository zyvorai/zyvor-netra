# Social assets

| File | What it is | Rebuild |
|---|---|---|
| `netra-share-card.png` | 1200×630 card, an earlier design; the docs site share image is now `netra-social-preview.png` | Raster artwork with no source in the repository. Its licence pill and version were redrawn in place for 0.28.0 (Apache 2.0 and v0.14 before); when the version moves, redraw the footer text the same way |
| `netra-social-preview.svg` / `.png` | 1280×640 docs site share image and GitHub Social preview. Upload it by hand in **Settings → General → Social preview** | `./docs/social/build-social-preview.sh` (Google Chrome) |
| `netra-banner.html` / `-light.png` / `-dark.png` | README banner, light and dark | `./docs/social/build-banner.sh` (Google Chrome) |
| `netra-social-card.html` / `.jpg` | 1600×900 (16:9) card for LinkedIn and X, in the brochure's look: the traffic-drop story in five steps | `./docs/social/build-social-card.sh` (Google Chrome and macOS `sips`, nothing to install) |
| `readme/*.html` | Three cards used by the README: `readme-how-it-works.jpg`, `readme-capabilities.jpg`, `readme-lease-safety.jpg` (written to `docs/ux/`) | `./docs/social/readme/build.sh` (Google Chrome and macOS `sips`, nothing to install) |
| `netra-field-sheet.html` / `.pdf` | One-page field sheet | Print `netra-field-sheet.html` to PDF with Chrome |

Every claim on the social card is one the [product brochure](../sales/brochure/README.md) already sources.
Licence wording follows `LICENSE`: the Zyvor Production Licence v2.0; a commercial license is required beyond the free grants of the [Free Use Addendum](https://github.com/zyvorai/zyvor-netra/blob/main/FREE-USE-ADDENDUM.md) for production use.

The dark hero (`netra-hero-dark.html` / `.jpg`) carries a dedication to Kerala and Thiruvananthapuram (English and Malayalam), a gold kasavu border along the bottom edge, and Malayalam letters mixed into the code rain.
The README's animated hero (`netra-hero.gif`) is the same page with `hero-motion.js` moving every part in a 4-second loop: `./docs/social/build-hero-gif.sh` (Google Chrome and ffmpeg).
The hero eye is drawn Kerala style: heavy kohl with a winged tail, a gold-ringed iris with a ring of hex all the way round, a bindi, and a gold line-art backwater scene (palms and a kettuvallam houseboat) along the left.
The 16:9 card and the three README cards share the Kerala backwater scene (sunset, palms, a lit kettuvallam and its reflection) from `kerala-scene.js`, which draws it from a fixed seed. The README cards render 142 px taller than before to make room for it.
