# QorHub marketing site

Static landing page for QorHub. It follows the QorTime visual language (dark ground, blue/cyan accents, glass cards, system type) and uses the vendored [Motion](https://motion.dev) library for entrance, scroll, and hover animation.

GitHub Pages publishes this folder as the site root at [https://conwan30.github.io/qorhub/](https://conwan30.github.io/qorhub/). The previous 60-second demo stays at [/demo/](https://conwan30.github.io/qorhub/demo/). The browser workbench stays at [/check/](https://conwan30.github.io/qorhub/check/) and is also copied to [/demo/check/](https://conwan30.github.io/qorhub/demo/check/).

## Preview the marketing page alone

```sh
cd site
python3 -m http.server 4173
```

Open [http://127.0.0.1:4173/](http://127.0.0.1:4173/). Demo and workbench links on this standalone preview resolve only after the combined Pages artifact is staged.

## Preview the combined Pages artifact

```sh
rustup target add wasm32-unknown-unknown
bash scripts/build_check_page.sh
bash scripts/stage_pages.sh
python3 -m http.server 4173 --directory _site
```

Then open `/`, `/demo/`, and `/check/`.

## Check / build

No bundler is required. The check script confirms the static files, SEO tags, and crawler rules. The build script also rasterizes `assets/og.png` when Chrome is available.

```sh
cd site
npm run check
npm run build
```

## Contents

- `index.html` — marketing page
- `css/site.css` — QorTime-aligned tokens and layout
- `js/site.js` — Motion animations, reduced-motion fallback, mobile nav
- `vendor/motion.js` — Motion 12/15 browser build
- `robots.txt`, `sitemap.xml`, `llms.txt` — crawler and assistant discovery
- `assets/` — mark, favicon, Open Graph art

## Claims

Copy is limited to capabilities documented in this repository and in [ConWan30/qorhub-openfactory](https://github.com/ConWan30/qorhub-openfactory). Experimental and release-candidate items stay labeled. The VAPI Zenodo paper is linked as related family research, not as the QorHub standard.
