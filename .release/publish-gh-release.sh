#!/bin/sh

set -e

# shellcheck source=.release/base.sh
. .release/base.sh

TAG_NAME="v$(get_version)"

if ! release_exists "$TAG_NAME"; then
    echo "ERROR: no release $TAG_NAME, run .release/tag.sh first"
    exit 1
fi

if [ "$(gh release view "$TAG_NAME" --json isDraft --jq .isDraft)" != "true" ]; then
    echo "release $TAG_NAME is already published"
    exit 0
fi

gh release edit "$TAG_NAME" --draft=false --latest
