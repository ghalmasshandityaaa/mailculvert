#!/usr/bin/env bash
# Packs the image, a compose file, the documentation and checksums into one archive, for a machine without internet.
#   deploy/offline.sh <image>:<version> [directory for the archive]
# Uses the image on this machine, or pulls it. Build one with: docker compose build
set -euo pipefail

image=${1:?usage: deploy/offline.sh <image>:<version> [directory]}
out=$(cd "${2:-.}" && pwd)
version=${image##*:}
if [[ $image == *@* || $image != *:* || $version == */* ]]; then
  echo "Name the image with its version, such as docker.io/example/mailculvert:0.1.0. A digest has no name after docker load." >&2
  exit 1
fi
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
arch=$(docker image inspect --format '{{.Architecture}}' "$image")

name=mailculvert-$version-offline-$arch
work=$(mktemp -d "$out/.offline.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
cd "$(dirname "$0")/.."

docker save "$image" | gzip >"$work/$name/image.tar.gz"
sed "s|\${MAILCULVERT_IMAGE:?set MAILCULVERT_IMAGE to a version-pinned image}|\${MAILCULVERT_IMAGE:-$image}|" \
  deploy/compose.image.yaml >"$work/$name/compose.yaml"
grep -qF "$image" "$work/$name/compose.yaml"
cp -r README.md CHANGELOG.md CONTRIBUTING.md SECURITY.md LICENSE THIRD-PARTY-NOTICES.md docs "$work/$name/"
cat >"$work/$name/INSTALL.txt" <<TEXT
Mailculvert $version for linux/$arch, without internet. Needs Docker with Compose.

  sha256sum --quiet -c SHA256SUMS && docker load -i image.tar.gz && docker compose up -d
  docker compose exec mailculvert mailculvert setup-code

Then open http://localhost:8080. README.md and docs/operations.md say how to go on.
To upgrade, make a backup first, and then do the same with the newer archive.
TEXT
(cd "$work/$name" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)

tar -C "$work" -czf "$out/$name.tar.gz" "$name"
(cd "$out" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
cat <<TEXT
$out/$name.tar.gz

Copy it and its .sha256 file to a linux/$arch machine. There:

  sha256sum -c $name.tar.gz.sha256 && tar -xzf $name.tar.gz && cd $name
  sha256sum --quiet -c SHA256SUMS && docker load -i image.tar.gz && docker compose up -d
TEXT
