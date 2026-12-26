#!/usr/bin/env bash
# Installs a published image the way a new user does: from a registry, in an empty directory, without the
# repository. Uses a registry on this machine, and removes everything that it made.
#   deploy/check-image-install.sh mailculvert:local
set -euo pipefail
source=${1:?name the image to install}
here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$here/../Cargo.toml" | head -1)
registry=127.0.0.1:${REGISTRY_PORT:-5055}
image=$registry/example/mailculvert:$version
export MAILCULVERT_IMAGE=$image MAILCULVERT_HTTP_PORT=18080 MAILCULVERT_SMTP_PORT=12525 MAILCULVERT_SMTPS_PORT=14650
export COMPOSE_PROJECT_NAME=mailculvert-install-check
work=$(mktemp -d "${WORK_DIR:-$HOME}/mailculvert-install-XXXXXX")
finish() {
  [ -f "$work/compose.yaml" ] && docker compose --project-directory "$work" -f "$work/compose.yaml" down --volumes --timeout 45 >/dev/null 2>&1
  docker rm -f mailculvert-check-registry mailculvert-check-run >/dev/null 2>&1
  docker volume rm mailculvert_check_data mailculvert_check_keys >/dev/null 2>&1
  docker image rm "$image" >/dev/null 2>&1
  rm -rf "$work"
}
trap 'finish || true' EXIT
say() { printf '\n== %s\n' "$*"; }
healthy() { # container
  for _ in $(seq 60); do
    [ "$(docker inspect --format '{{.State.Health.Status}}' "$1")" = healthy ] && return
    sleep 1
  done
  docker logs "$1" >&2
  return 1
}

say "Publish to a registry on this machine"
docker run -d --name mailculvert-check-registry -p "$registry:5000" registry:3 >/dev/null
docker tag "$source" "$image"
for _ in $(seq 20); do docker push -q "$image" 2>/dev/null && break || sleep 1; done
docker image rm "$image" >/dev/null

say "Compose, with one file in an empty directory"
cp "$here/compose.image.yaml" "$work/compose.yaml"
cd "$work" && ls -A
docker compose up -d --quiet-pull --wait
curl -fsS "http://127.0.0.1:18080/readyz"; echo
code=$(docker compose exec -T mailculvert mailculvert setup-code)
[ -n "$code" ] && echo "a setup code was made"
origin=http://127.0.0.1:18080
made=$(curl -sS -o answer.json -w '%{http_code}' "$origin/api/v1/setup/admin" -H "origin: $origin" -H 'content-type: application/json' \
  -d "{\"code\":\"$code\",\"email\":\"admin@example.com\",\"display_name\":\"Admin\",\"password\":\"correct horse battery\"}")
[ "$made" = 201 ] && echo "the first administrator exists"
again=$(curl -sS -o /dev/null -w '%{http_code}' "$origin/api/v1/setup/admin" -H "origin: $origin" -H 'content-type: application/json' \
  -d "{\"code\":\"$code\",\"email\":\"other@example.com\",\"display_name\":\"Other\",\"password\":\"correct horse battery\"}")
[ "$again" != 201 ] && echo "the code does not work twice: $again"

say "The installation survives a new container"
docker compose up -d --force-recreate --wait --quiet-pull 2>/dev/null
signed=$(curl -sS -o /dev/null -w '%{http_code}' "$origin/api/v1/session" -H "origin: $origin" -H 'content-type: application/json' \
  -d '{"email":"admin@example.com","password":"correct horse battery"}')
[ "$signed" = 200 ] && echo "the administrator signs in"
docker compose exec -T mailculvert mailculvert backup create | tail -1
id=$(docker compose ps -q mailculvert)
docker inspect "$id" --format 'user {{.Config.User}}, read-only {{.HostConfig.ReadonlyRootfs}}, dropped {{.HostConfig.CapDrop}}'
docker compose down --volumes --timeout 45 2>/dev/null

say "docker run, as the README says"
docker run -d --name mailculvert-check-run --stop-timeout 45 --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --ulimit core=0 -p 127.0.0.1:18080:8080 \
  -v mailculvert_check_data:/data -v mailculvert_check_keys:/keys "$image" >/dev/null
healthy mailculvert-check-run
docker exec mailculvert-check-run mailculvert version
docker stop mailculvert-check-run >/dev/null
echo "stopped with code $(docker inspect --format '{{.State.ExitCode}}' mailculvert-check-run)"

say "Everything passed"
