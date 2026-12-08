#!/usr/bin/env bash
set -euo pipefail
profile=$1
assembly=$(realpath "$2")
report=$(realpath -m "$3")
image=$4
mkdir -p "$report"
scratch=$(mktemp -d)
container="mldsa-bind-$profile-$$"
cleanup() {
  # Copy only explicit public evidence and named logs, never the private-key workspace.
  for server in root parent child; do
    docker exec "$container" cat "/fixture/$server.log" > "$report/$server.log" 2>/dev/null || true
  done
  docker exec "$container" cat /fixture/child-negative.log > "$report/child-negative.log" 2>/dev/null || true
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
  --mount "type=bind,src=$PWD/tests/DnssecInteroperability/bind/setup.sh,dst=/setup.sh,readonly" \
  --entrypoint /bin/sh "$image" -c 'while :; do sleep 60; done'
pid=$(docker inspect -f '{{.State.Pid}}' "$container")
sudo nsenter -t "$pid" -n ip link set lo up
for ip in 192.0.2.53 192.0.2.54 192.0.2.55; do
  sudo nsenter -t "$pid" -n ip address add "$ip/32" dev lo
done
sudo nsenter -t "$pid" -n ip -6 address add 2001:db8::55/128 dev lo nodad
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
docker exec "$container" /bin/sh /setup.sh "$profile" 2>&1 | tee "$report/signing.log"
# Match the pinned image's normal service account and check its actual access.
docker exec "$container" id bind > "$report/service-account.txt"
for server in root parent child; do
  docker exec --user bind "$container" /bin/sh -ec "test -r /fixture/$server.conf; test -w /fixture/run-$server; test -x /fixture/run-$server; named-checkconf /fixture/$server.conf"
done
docker exec --user bind "$container" /bin/sh -ec 'for file in /fixture/public/*; do test -r "$file"; done; for dir in root test example nsec nsec3 dual legacy unsigned keydual classicalds optout rollover; do test ! -x "/fixture/$dir"; done'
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
  docker exec "$container" cat /fixture/child-negative.log >&2 || true
  return 1
}
ready 192.0.2.53 .
ready 192.0.2.54 test.
ready 192.0.2.54 example.
ready 192.0.2.55 nsec.test.
ready 192.0.2.55 nsec3.test.
ready 192.0.2.55 dual.test.
ready 192.0.2.55 keydual.test.
ready 192.0.2.55 legacy.example.
ready 192.0.2.55 classicalds.example.
ready 192.0.2.55 unsigned.example.
ready 192.0.2.55 optout.example.
ready 192.0.2.55 rollover.test.
ready 2001:db8::55 nsec.test.
# Measure actual BIND UDP truncation without dig's automatic TCP retry.
for size in 1232 4096; do
  docker exec "$container" dig @192.0.2.55 nsec.test. DNSKEY +dnssec +norecurse "+bufsize=$size" +ignore +time=2 +tries=1 > "$report/dnskey-udp-$size.txt"
  grep -Eq 'flags:.*[[:space:]]tc([[:space:]]|;)' "$report/dnskey-udp-$size.txt"
done
docker exec "$container" dig @192.0.2.55 nsec.test. DNSKEY +dnssec +norecurse +tcp +time=2 +tries=1 > "$report/dnskey-tcp.txt"
grep -q 'status: NOERROR' "$report/dnskey-tcp.txt"
# Independently observe UDP truncation for the same questions used by TR01-03.
for spec in '192.0.2.55 www.nsec.test. A answer' '192.0.2.54 classicalds.example. DS ds' '192.0.2.55 nonexistent.nsec3.test. A denial'; do
  read -r ip name type label <<< "$spec"
  docker exec "$container" dig "@$ip" "$name" "$type" +dnssec +norecurse +bufsize=1232 +ignore +time=2 +tries=1 > "$report/$label-udp-1232.txt"
  grep -Eq 'flags:.*[[:space:]]tc([[:space:]]|;)' "$report/$label-udp-1232.txt"
  docker exec "$container" dig "@$ip" "$name" "$type" +dnssec +norecurse +tcp +time=2 +tries=1 > "$report/$label-tcp.txt"
  if [[ "$label" == denial ]]; then
    grep -q 'status: NXDOMAIN' "$report/$label-tcp.txt"
  else
    grep -q 'status: NOERROR' "$report/$label-tcp.txt"
  fi
done
# Establish IPv6 authority and truncation independently of the resolver.
docker exec "$container" dig -6 @2001:db8::55 www.nsec.test. A +dnssec +norecurse +bufsize=1232 +ignore +time=2 +tries=1 > "$report/ipv6-udp.txt"
grep -Eq 'flags:.*[[:space:]]tc([[:space:]]|;)' "$report/ipv6-udp.txt"
docker exec "$container" dig -6 @2001:db8::55 www.nsec.test. A +dnssec +norecurse +tcp +time=2 +tries=1 > "$report/ipv6-tcp.txt"
grep -q 'status: NOERROR' "$report/ipv6-tcp.txt"
docker exec "$container" dig @192.0.2.54 unsigned.example. DS +dnssec +norecurse +tcp +time=2 +tries=1 > "$report/optout-ds.txt"
grep -q 'status: NOERROR' "$report/optout-ds.txt"
# Drop privilege for the resolver process while joining only the network namespace.
sudo nsenter -t "$pid" -n runuser -u "$USER" -- "$(command -v dotnet)" "$assembly" "$profile" "$scratch/public" "$report/results.json"

# Run the negative snapshots only after the independently verified positive baseline passes.
python3 tests/DnssecInteroperability/bind/negative-snapshots.py "$scratch/public" "$report/negative-zones"
docker exec "$container" mkdir -m 755 /fixture/negative
docker cp "$report/negative-zones/." "$container:/fixture/negative/"
docker exec "$container" /bin/sh -ec '
  chmod 755 /fixture/negative
  chmod 644 /fixture/negative/*.zone
  sed "s@/fixture/public/nsec.zone@/fixture/negative/nsec.zone@;s@/fixture/public/dual.zone@/fixture/negative/dual.zone@;s@/fixture/public/nsec3.zone@/fixture/negative/nsec3.zone@;s@/fixture/public/keydual.zone@/fixture/negative/keydual.zone@;s@/fixture/public/classicalds.zone@/fixture/negative/classicalds.zone@" /fixture/child.conf > /fixture/child-negative.conf
  chmod 644 /fixture/child-negative.conf
  named-checkconf /fixture/child-negative.conf
  pid=$(cat /fixture/run-child/named.pid)
  kill -TERM "$pid"
  for i in $(seq 1 30); do
    if ! kill -0 "$pid" 2>/dev/null; then exit 0; fi
    sleep 1
  done
  echo "Original child authority did not terminate" >&2
  exit 1
'
docker exec -d "$container" /bin/sh -c 'exec named -g -u bind -c /fixture/child-negative.conf > /fixture/child-negative.log 2>&1'
ready 192.0.2.55 nsec.test.
ready 192.0.2.55 dual.test.
ready 192.0.2.55 nsec3.test.
ready 192.0.2.55 keydual.test.
ready 192.0.2.55 classicalds.example.
sudo nsenter -t "$pid" -n runuser -u "$USER" -- "$(command -v dotnet)" "$assembly" "$profile" "$scratch/public" "$report/negative-results.json" negative
