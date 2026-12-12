#!/usr/bin/env bash
# release-notes.sh TAG [REPO]: Markdown release notes for TAG from the commits since the
# previous v* tag. Each commit subject becomes a bullet; "- " bullets in the commit body
# become sub-bullets (prose paragraphs are left out). Used by the release workflow.
# To replace an existing release's notes: scripts/release-notes.sh vX.Y.Z | gh release edit vX.Y.Z --notes-file -
set -euo pipefail
tag=$1
repo=${2:-${GITHUB_REPOSITORY:-paidem/tokd}}
prev=$(git describe --tags --abbrev=0 --match 'v*' "$tag^" 2>/dev/null || true)
range=${prev:+$prev..}$tag

echo "## What's changed"
echo
git log --reverse --no-merges --format='%x1e%s%n%b' "$range" | awk '
  function flush() { if (item != "") print "  - " item; item = "" }
  /^\x1e/ { flush(); print "- " substr($0, 2); next }
  /^- /   { flush(); item = substr($0, 3); next }
  /^  +[^ ]/ && item != "" { sub(/^ +/, ""); item = item " " $0; next }
  { flush() }
  END { flush() }'
if [ -n "$prev" ]; then
  echo
  echo "**Full changelog**: https://github.com/$repo/compare/$prev...$tag"
fi
