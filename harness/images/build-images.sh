#!/usr/bin/env bash
# Build the two W3-10 images and print their ids. Re-running with the same
# inputs reuses the layer cache; the ids printed are what arms/*.json records.
#
# Usage: harness/images/build-images.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

docker build --quiet -f "$here/builder.Dockerfile" -t w310-builder:1 "$here" >/dev/null
docker build --quiet -f "$here/conductor.Dockerfile" -t w310-builder-conductor:1 "$here" >/dev/null

for image in w310-builder:1 w310-builder-conductor:1; do
  printf '%s %s\n' "$image" "$(docker image inspect --format '{{.Id}}' "$image")"
done
