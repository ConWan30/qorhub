# QorHub marketing site

Static landing page for QorHub. It follows the QorTime visual language (dark ground, blue/cyan accents, glass cards, system type) and uses the vendored [Motion](https://motion.dev) library for entrance, scroll, and hover animation.

This folder is **not** wired into GitHub Pages. The current Pages workflow still publishes `web/`. Do not deploy or merge this site until the owner has reviewed screenshots and approved publication.

## Preview

```sh
cd site
python3 -m http.server 4173
```

Open [http://127.0.0.1:4173/](http://127.0.0.1:4173/).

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
