#!/usr/bin/env bash
set -euo pipefail
report=$(realpath -m "$1")
image=$2
mkdir -p "$report"
scratch=$(mktemp -d)
container="classical-bind-${BASHPID}"
cleanup() {
  # Copy only explicit public evidence and named logs, never the private-key workspace.
  for server in root parent child; do
    docker exec "$container" cat "/fixture/$server.log" > "$report/$server.log" 2>/dev/null || true
  done
  docker cp "$container:/fixture/public/." "$report/signed-zones" 2>/dev/null || true
  docker rm -f "$container" >/dev/null 2>&1 || true
  sudo rm -rf "$scratch"
}
trap cleanup EXIT
mkdir -p "$report/signed-zones"
git rev-parse HEAD > "$report/candidate.sha"
printf '%s\n' "$image" > "$report/image.txt"
dotnet --info > "$report/dotnet.txt"
docker image inspect "$image" > "$report/image.json"
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | grep -Fx "$image" > "$report/image-digest.txt"
docker run -d --name "$container" --network none --user 0:0 \
  --mount "type=bind,src=$scratch,dst=/fixture" \
  --mount "type=bind,src=$PWD/TechnitiumLibrary.UnitTests/Dns/Dnssec/bind/setup.sh,dst=/setup.sh,readonly" \
  --entrypoint /bin/sh "$image" -c 'while :; do sleep 60; done'
pid=$(docker inspect -f '{{.State.Pid}}' "$container")
sudo nsenter -t "$pid" -n ip link set lo up
for ip in 192.0.2.53 192.0.2.54 192.0.2.55; do
  sudo nsenter -t "$pid" -n ip address add "$ip/32" dev lo
done
{
  sudo nsenter -t "$pid" -n ip address show
  sudo nsenter -t "$pid" -n ip route show table all
  sudo nsenter -t "$pid" -n ip -6 route show table all
} > "$report/routes.txt"
test -z "$(sudo nsenter -t "$pid" -n ip route show default)"
test -z "$(sudo nsenter -t "$pid" -n ip -6 route show default)"
# Verify the actual runtime and capability, not just an image tag.
docker exec "$container" named -V > "$report/bind-version.txt" 2>&1
grep -Eq 'BIND 9\.21\.28([[:space:]]|[-(]|$)' "$report/bind-version.txt"
grep -i OpenSSL "$report/bind-version.txt" > "$report/provider-version.txt"
docker exec "$container" /bin/sh /setup.sh 2>&1 | tee "$report/signing.log"
# Match the pinned image's normal service account and check its actual access.
docker exec "$container" id bind > "$report/service-account.txt"
for server in root parent child; do
  docker exec --user bind "$container" /bin/sh -ec "test -r /fixture/$server.conf; test -w /fixture/run-$server; test -x /fixture/run-$server; named-checkconf /fixture/$server.conf"
done
docker exec --user bind "$container" /bin/sh -ec 'for file in /fixture/public/*; do test -r "$file"; done; for dir in root test nsec nsec3 unsigned; do test ! -x "/fixture/$dir"; done'
for server in root parent child; do
  docker exec -d "$container" /bin/sh -c "exec named -g -u bind -c /fixture/$server.conf > /fixture/$server.log 2>&1"
done
ready() {
  local ip=$1 zone=$2 result
  for ((i=0;i<30;i++)); do
    result=$(docker exec "$container" dig "@$ip" "$zone" SOA +tcp +norecurse +dnssec +time=1 +tries=1 2>&1) || true
    if grep -q 'status: NOERROR' <<< "$result" && grep -Eq 'flags:.*[[:space:]]aa([[:space:]]|;)' <<< "$result"; then
      printf '%s\n' "$result" >> "$report/readiness.txt"
      return 0
    fi
    sleep 1
  done
  printf 'Authority not ready: %s %s\n%s\n' "$ip" "$zone" "$result" >&2
  for server in root parent child; do
    printf '\n--- %s startup log ---\n' "$server" >&2
    docker exec "$container" cat "/fixture/$server.log" >&2 || true
  done
  return 1
}
ready 192.0.2.53 .
ready 192.0.2.54 test.
ready 192.0.2.55 nsec.test.
ready 192.0.2.55 nsec3.test.
ready 192.0.2.55 unsigned.test.
# Run a dedicated test host in the isolated namespace; no ordinary tests share its root hints.
sudo nsenter -t "$pid" -n runuser -u "$USER" -- env DNSSEC_BIND_FIXTURES="$scratch/public" "$(command -v dotnet)" test TechnitiumLibrary.UnitTests/TechnitiumLibrary.UnitTests.csproj --no-build --no-restore -c Release --filter 'TestCategory=BindIntegration' --logger 'console;verbosity=normal' --logger 'trx;LogFileName=bind.trx' --results-directory "$report" -- RunConfiguration.TreatNoTestsAsError=true
