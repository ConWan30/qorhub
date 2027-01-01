#!/usr/bin/env bash
# Assemble the GitHub Pages artifact:
#   /            marketing site from site/
#   /demo/       existing 60-second demo from web/index.html
#   /demo/check/ browser workbench
#   /check/      same workbench, kept so existing public URLs still resolve
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -f web/check/generated/qor-verify-wasm.js ] || [ ! -f web/check/generated/conformance-vectors.js ]; then
  echo "error: run scripts/build_check_page.sh before staging Pages" >&2
  exit 1
fi

rm -rf _site
mkdir -p _site

# Marketing landing page and its static assets. Skip local tooling.
cp site/index.html site/robots.txt site/sitemap.xml site/llms.txt _site/
cp -R site/css site/js site/assets site/vendor _site/

stage_workbench() {
  local dest="$1"
  mkdir -p "$dest/generated" "$dest/samples"
  cp web/check/{index.html,styles.css,app.js,check-core.js,qorhub-logo.svg} "$dest/"
  cp web/check/generated/{qor-verify-wasm.js,conformance-vectors.js} "$dest/generated/"
  cp -R web/check/samples/stage01 "$dest/samples/"
  # The workbench HTML loads these v2 sample scripts; include them so /check/ stays complete.
  cp -R web/check/samples/v2 "$dest/samples/"
}

mkdir -p _site/demo
cp web/index.html _site/demo/index.html
stage_workbench _site/demo/check
stage_workbench _site/check

echo "staged Pages artifact in _site"
