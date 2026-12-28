#!/usr/bin/env bash
# Proves the one-image setup: run the image with only VOSSKEN_ORIGIN, read
# the pin and the first invite from the logs, check health and the served key, use the CLI
# through docker exec, restart, check the pin is the same and no second first invite appears.
# Usage: scripts/image-test.sh [image]   (`make image-test` builds the image first)
set -euo pipefail

IMAGE=${1:-vossken-server:latest}
NAME=vossken-image-test-$$
VOL=vossken-image-test-$$
PORT=${PORT:-18443}

cleanup() {
  docker container rm --force "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  docker logs "$NAME" 2>&1 | sed -E 's/invite=[A-Za-z0-9_-]+/invite=<hidden>/g' >&2 || true
  exit 1
}

wait_healthy() {
  for _ in $(seq 1 60); do
    status=$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null || echo none)
    [ "$status" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || fail "container stopped"
    sleep 1
  done
  fail "not healthy after 60 s"
}

echo "== image"
# Unpacked size as `docker image ls` shows it (inspect's .Size is the compressed size with
# the containerd image store).
size=$(docker image ls "$IMAGE" --format '{{.Size}}' | head -1)
echo "size: $size (compressed $(($(docker image inspect "$IMAGE" -f '{{.Size}}') / 1000000)) MB)"
awk -v s="$size" 'BEGIN { n = s + 0; if (s ~ /GB$/ || (s ~ /MB$/ && n > 25)) exit 1 }' || fail "image over 25 MB"
[ "$(docker image inspect "$IMAGE" -f '{{.Config.User}}')" = "65532:65532" ] || fail "image does not run as non-root"

echo "== refuses to start without VOSSKEN_ORIGIN"
if docker run --rm "$IMAGE" >/dev/null 2>&1; then fail "started without an origin"; fi

echo "== first start (only VOSSKEN_ORIGIN)"
docker volume create "$VOL" >/dev/null
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8443" -v "$VOL:/data" \
  -e VOSSKEN_ORIGIN="https://localhost:$PORT" "$IMAGE" >/dev/null
wait_healthy
logs=$(docker logs "$NAME" 2>&1)
pin1=$(grep -oE '^pin: sha256/[A-Za-z0-9+/=]+' <<<"$logs" | head -1 | cut -d' ' -f2)
[ -n "$pin1" ] || fail "no pin in the logs"
grep -qE 'vossken://server\?[^ ]*invite=[A-Za-z0-9_-]{43}' <<<"$logs" || fail "no setup link with an invite"
grep -q '▀' <<<"$logs" || fail "no QR code"
echo "pin: $pin1"

echo "== the server answers over TLS with that pin"
spki=$(openssl s_client -connect "127.0.0.1:$PORT" -servername localhost </dev/null 2>/dev/null |
  openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
[ "sha256/$spki" = "$pin1" ] || fail "served key does not match the printed pin"
info=$(curl -fsS --insecure "https://127.0.0.1:$PORT/v1/info")
[ "$info" = '{"api":1,"minClientApi":1}' ] || fail "info: $info"

echo "== CLI through docker exec"
# Output is captured first: with pipefail, `cmd | grep -q` can fail when grep exits early
# and cmd gets SIGPIPE.
exec_out() { docker exec "$NAME" vossken "$@" 2>&1 || fail "vossken $*"; }
grep -q unused <<<"$(exec_out server invite ls)" || fail "invite ls"
grep -q 'invite=' <<<"$(exec_out server invite create --expires 1d)" || fail "invite create"
grep -qF "$pin1" <<<"$(exec_out server pin)" || fail "pin command"
grep -q written <<<"$(exec_out server backup /data/backup-test.db)" || fail "backup"
grep -q 'API 1' <<<"$(exec_out version)" || fail "version"

echo "== restart: same pin, no second first invite"
docker restart "$NAME" >/dev/null
wait_healthy
logs2=$(docker logs "$NAME" 2>&1)
pins=$(grep -oE '^pin: sha256/[A-Za-z0-9+/=]+' <<<"$logs2" | cut -d' ' -f2 | sort -u)
[ "$pins" = "$pin1" ] || fail "pin changed across restart: $pins"
[ "$(grep -c 'First start' <<<"$logs2")" = 1 ] || fail "a second first invite was printed"
[ "$(grep -c '^pin: ' <<<"$logs2")" = 2 ] || fail "expected two starts in the log"

echo "== request logs hold no tokens or addresses"
reqlog=$(docker logs "$NAME" 2>&1 | grep -E 'level=' || true)
[ -n "$reqlog" ] || fail "no request log lines"
if grep -qE '172\.[0-9]+\.|127\.0\.0\.1:[0-9]|192\.168\.|Bearer|invite=' <<<"$reqlog"; then
  fail "request log contains an address or a secret"
fi

echo "PASS"
