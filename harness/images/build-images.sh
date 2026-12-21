#!/usr/bin/env bash
# Build the two W3-10 images, print their ids, and check them against arms/*.json:
# each image id must equal the recorded one, the conductor image must be built on the
# recorded plain image (its parent layers), and the plugins installed in it must be the
# recorded versions and commit shas. Re-running with the same inputs reuses the layer
# cache, and no provenance or SBOM attestation (they carry a build timestamp) is attached,
# so the ids do not change. Exit 1 on any mismatch.
#
# Usage: harness/images/build-images.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
arms="$here/../../arms"

docker build --quiet --provenance=false --sbom=false -f "$here/builder.Dockerfile" -t w310-builder:1 "$here" >/dev/null
docker build --quiet --provenance=false --sbom=false -f "$here/conductor.Dockerfile" -t w310-builder-conductor:1 "$here" >/dev/null

fail=0
for arm in plain conductor; do
  image="$(jq -r .image "$arms/$arm.json")"
  want="$(jq -r .image_id "$arms/$arm.json")"
  got="$(docker image inspect --format '{{.Id}}' "$image")"
  [ "$got" = "$want" ] && echo "OK   $image $got" || { echo "DIFF $image $got (arms/$arm.json: $want)"; fail=1; }
done

# The conductor image's layers start with every layer of the plain image.
plain_layers="$(docker image inspect --format '{{json .RootFS.Layers}}' w310-builder:1 | jq -c .)"
n="$(echo "$plain_layers" | jq length)"
cond_prefix="$(docker image inspect --format '{{json .RootFS.Layers}}' w310-builder-conductor:1 | jq -c ".[:$n]")"
[ "$cond_prefix" = "$plain_layers" ] && echo "OK   conductor image is built on w310-builder:1 ($n layers)" \
  || { echo "DIFF conductor image is not built on the current w310-builder:1"; fail=1; }

# The installed plugins, as the image itself recorded them at build time.
installed="$(docker run --rm --entrypoint cat w310-builder-conductor:1 \
  /home/builder/.claude/plugins/installed_plugins.json)"
for row in $(jq -c '.plugins[]' "$arms/conductor.json"); do
  id="$(echo "$row" | jq -r .id)"; ver="$(echo "$row" | jq -r .version)"; sha="$(echo "$row" | jq -r .gitCommitSha)"
  match="$(echo "$installed" | jq -r --arg id "$id" '.plugins[$id][0] | "\(.version) \(.gitCommitSha)"')"
  [ "$match" = "$ver $sha" ] && echo "OK   $id $ver $sha" \
    || { echo "DIFF $id installed '$match', arms/conductor.json '$ver $sha'"; fail=1; }
done
exit "$fail"
