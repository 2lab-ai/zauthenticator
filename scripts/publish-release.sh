#!/usr/bin/env bash
# Called after CI, with the same manifest version already applied and the local ZIP checked.
set -euo pipefail
TAG="v$VERSION"
ZIP="zauthenticator-$VERSION.zip"
TAG_REF="refs/tags/$TAG"
NOTES="$RUNNER_TEMP/release-notes.md"
MARKER="<!-- zauthenticator:$GITHUB_RUN_ID -->"

remote_git() {
  git -c credential.helper= -c 'credential.helper=!gh auth git-credential' "$@"
}

# Never publish an old main checkout after a newer push. A retry can see our own bump.
remote_git fetch --tags origin refs/heads/main:refs/remotes/origin/main
tip=$(git rev-parse refs/remotes/origin/main)
tagged=$(git rev-parse --verify --quiet "$TAG_REF^{commit}" || true)
if [[ "$GITHUB_REF" == refs/heads/main && "$tip" != "$GITHUB_SHA" && "$tip" != "$tagged" ]]; then
  echo "Superseded by a newer main push. No release created."
  exit 0
fi

git add -- extension/manifest.json
if [[ -n "$tagged" ]]; then
  test "$(git write-tree)" = "$(git rev-parse "$TAG_REF^{tree}")"
  if [[ "$BUMP" == true ]]; then
    test "$(git show -s --format=%P "$tagged")" = "$GITHUB_SHA"
    test "$(git show -s --format=%s "$tagged")" = "chore(release): $TAG"
  else
    test "$tagged" = "$GITHUB_SHA"
  fi
else
  test "$GITHUB_REF" = refs/heads/main
  if [[ "$BUMP" == true ]]; then
    git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
      commit -m "chore(release): $TAG" -- extension/manifest.json
  fi
  # A racing push or a conflicting tag rejects both updates together. Never force either ref.
  remote_git push --atomic origin HEAD:refs/heads/main "HEAD:$TAG_REF"
fi

sha=$(sha256sum "dist/$ZIP" | cut -d ' ' -f 1)
cat > "$NOTES" <<EOF
Unzip, then load the folder with "Load unpacked" on chrome://extensions or edge://extensions (Developer mode). See the README.

SHA-256

\`\`\`
$sha  $ZIP
\`\`\`

$MARKER
EOF

# If an attempt stopped after tagging, resume it. Never replace a published asset.
if release=$(gh release view "$TAG" --json isDraft,body); then
  if [[ "$(jq -r .isDraft <<< "$release")" == true ]]; then
    jq -e --arg marker "$MARKER" '.body | contains($marker)' <<< "$release" >/dev/null
    gh release upload "$TAG" "dist/$ZIP" --clobber
    gh release edit "$TAG" --draft=false --notes-file "$NOTES"
  else
    gh release download "$TAG" --pattern "$ZIP" --dir "$RUNNER_TEMP"
    sha=$(sha256sum "$RUNNER_TEMP/$ZIP" | cut -d ' ' -f 1)
    jq -e --arg line "$sha  $ZIP" '.body | contains($line)' <<< "$release" >/dev/null
    unzip -q "$RUNNER_TEMP/$ZIP" -d "$RUNNER_TEMP/published"
    diff -r extension "$RUNNER_TEMP/published"
    if ! jq -e --arg marker "$MARKER" '.body | contains($marker)' <<< "$release" >/dev/null; then
      echo "$TAG was published outside this run. Avoiding a duplicate submission."
      exit 0
    fi
  fi
else
  gh release create "$TAG" "dist/$ZIP" --verify-tag --title "zauthenticator $VERSION" --notes-file "$NOTES"
fi
echo "sha256=$sha" >> "$GITHUB_OUTPUT"
