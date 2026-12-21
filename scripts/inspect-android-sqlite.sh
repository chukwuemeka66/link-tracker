#!/bin/sh

set -eu

if [ "$#" -ne 2 ]; then
	printf 'usage: %s <acquisition-directory> <output-directory>\n' "$0" >&2
	exit 2
fi

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
ARCHIVE_DIR=$(CDPATH= cd -- "$1" && pwd -P)
OUTPUT_DIR=$2

[ -f "$ARCHIVE_DIR/acquisition.json" ] ||
	printf 'acquisition.json is missing in %s\n' "$ARCHIVE_DIR" >&2
[ -f "$ARCHIVE_DIR/acquisition.json" ] || exit 1

if [ -e "$OUTPUT_DIR" ]; then
	printf 'output directory already exists: %s\n' "$OUTPUT_DIR" >&2
	exit 1
fi

mkdir -p "$(dirname -- "$OUTPUT_DIR")"
mkdir "$OUTPUT_DIR"
OUTPUT_DIR=$(CDPATH= cd -- "$OUTPUT_DIR" && pwd -P)
chmod 0777 "$OUTPUT_DIR"

docker build \
	--tag link-tracker/sqlite-inspector:local \
	--file "$REPO_ROOT/Dockerfile.sqlite-inspect" \
	"$REPO_ROOT"

docker run --rm \
	--read-only \
	--network none \
	--cap-drop ALL \
	--security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,uid=65534,gid=65534,mode=0700 \
	--mount "type=bind,source=$ARCHIVE_DIR,target=/input,readonly" \
	--mount "type=bind,source=$OUTPUT_DIR,target=/output" \
	link-tracker/sqlite-inspector:local
