#!/bin/sh
# Runs inside the pinned, network-isolated BIND container.
set -eu
profile=$1
case "$profile" in
  migration) root_alg=ECDSAP256SHA256; parent_alg=ECDSAP256SHA256 ;;
  pure) root_alg=MLDSA44; parent_alg=MLDSA44 ;;
  *) exit 2 ;;
esac
cd /fixture
mkdir -p public
# The private key files and unsigned zones remain outside public/.
umask 077
make_zone() {
  dir=$1
  zone=$2
  address=$3
  ns=$4
  mkdir -p "$dir"
  cat > "$dir/unsigned" <<EOF
\$ORIGIN $zone
\$TTL 300
@ IN SOA $ns hostmaster.$zone 1 3600 600 86400 300
@ IN NS $ns
$ns IN A $address
EOF
}
# The root SOA needs a nonempty absolute RNAME without an extra dot.
make_zone root . 192.0.2.53 root.
sed -i 's/hostmaster\.\./hostmaster./' root/unsigned
make_zone test test. 192.0.2.54 ns.test.
make_zone example example. 192.0.2.54 ns.example.
leaf() {
  make_zone "$1" "$2" 192.0.2.55 "ns.$2"
  cat >> "$1/unsigned" <<'EOF'
www IN A 192.0.2.10
www IN A 192.0.2.11
www IN AAAA 2001:db8::10
text IN TXT "qualification"
mail IN A 192.0.2.20
@ IN MX 10 mail
*.wild IN A 192.0.2.30
exact.wild IN TXT "explicit owner"
branch.deep IN A 192.0.2.40
EOF
}
sign_zone() (
  dir=$1
  zone=$2
  denial=$3
  shift 3
  cd "$dir"
  : > ds
  for algorithm in "$@"; do
    ksk=$(dnssec-keygen -q -a "$algorithm" -f KSK "$zone")
    dnssec-keygen -q -a "$algorithm" "$zone" >/dev/null
    dnssec-dsfromkey -a SHA-256 "$ksk.key" >> ds
  done
  if [ "$denial" = nsec3 ]; then
    dnssec-signzone -S -K . -3 - -H 0 -o "$zone" -f signed unsigned
  elif [ "$denial" = optout ]; then
    dnssec-signzone -S -K . -3 - -H 0 -A -o "$zone" -f signed unsigned
  else
    dnssec-signzone -S -K . -o "$zone" -f signed unsigned
  fi
  dnssec-verify -o "$zone" signed
  named-checkzone "$zone" signed
  cp signed "/fixture/public/$dir.zone"
  cp ds "/fixture/public/$dir.ds"
)
delegate() {
  parent=$1
  child=$2
  zone=$3
  printf '%s IN NS ns.%s\nns.%s IN A 192.0.2.55\n' "$zone" "$zone" "$zone" >> "$parent/unsigned"
  if [ -f "$child/ds" ]; then cat "$child/ds" >> "$parent/unsigned"; fi
}
leaf nsec nsec.test.
leaf nsec3 nsec3.test.
leaf dual dual.test.
leaf keydual keydual.test.
leaf legacy legacy.example.
leaf classicalds classicalds.example.
leaf unsigned unsigned.example.
leaf optout optout.example.
leaf rollover rollover.test.
printf 'missing IN A 192.0.2.10\nmissing IN A 192.0.2.11\n' >> nsec/unsigned
for owner in badclassical mlonly; do
  printf '%s IN A 192.0.2.10\n%s IN A 192.0.2.11\n' "$owner" "$owner" >> dual/unsigned
done
printf 'alias IN CNAME www.legacy.example.\n' >> nsec/unsigned
printf 'alias IN CNAME random.wild.nsec.test.\n' >> legacy/unsigned
# Pure profile uses the same fixtures, but the root and test parent are also ML-DSA.
sign_zone nsec nsec.test. nsec MLDSA44
# Two independently generated active KSK/ZSK pairs exercise the overlap phase.
sign_zone rollover rollover.test. nsec MLDSA44 MLDSA44
sign_zone nsec3 nsec3.test. nsec3 MLDSA44
sign_zone dual dual.test. nsec ECDSAP256SHA256 MLDSA44
sign_zone keydual keydual.test. nsec ECDSAP256SHA256 MLDSA44
sign_zone legacy legacy.example. nsec ECDSAP256SHA256
sign_zone optout optout.example. nsec MLDSA44
sign_zone classicalds classicalds.example. nsec ECDSAP256SHA256 MLDSA44
# Keep both public keys and signatures, but publish only the classical DS.
awk '$3 == "DS" && $5 == 13 && $6 == 2 { print }' classicalds/ds > classicalds/classical.ds
test "$(wc -l < classicalds/classical.ds)" -eq 1
mv classicalds/classical.ds classicalds/ds
cp classicalds/ds public/classicalds.ds
named-checkzone unsigned.example. unsigned/unsigned
cp unsigned/unsigned public/unsigned.zone
delegate test nsec nsec.test.
delegate test rollover rollover.test.
delegate test nsec3 nsec3.test.
delegate test dual dual.test.
delegate test keydual keydual.test.
delegate example legacy legacy.example.
delegate example classicalds classicalds.example.
delegate example unsigned unsigned.example.
delegate example optout optout.example.
sign_zone test test. nsec "$parent_alg"
sign_zone example example. optout MLDSA44
for zone in test example; do
  printf '%s. IN NS ns.%s.\nns.%s. IN A 192.0.2.54\n' "$zone" "$zone" "$zone" >> root/unsigned
  cat "$zone/ds" >> root/unsigned
done
sign_zone root . nsec "$root_alg"

config() {
  server=$1
  address=$2
  shift 2
  ipv6=none
  if [ "$server" = child ]; then ipv6=2001:db8::55; fi
  mkdir "run-$server"
  chown bind "run-$server"
  cat > "$server.conf" <<EOF
options {
    directory "/fixture/run-$server";
    listen-on port 53 { $address; };
    listen-on-v6 port 53 { $ipv6; };
    recursion no;
    dnssec-validation no;
    notify no;
    allow-query { any; };
    allow-transfer { none; };
    minimal-responses no;
    max-udp-size 4096;
    querylog yes;
    pid-file "/fixture/run-$server/named.pid";
    session-keyfile "/fixture/run-$server/session.key";
    managed-keys-directory "/fixture/run-$server";
};
controls {};
EOF
  while [ "$#" -gt 0 ]; do
    printf 'zone "%s" { type primary; file "/fixture/public/%s.zone"; };\n' "$1" "$2" >> "$server.conf"
    shift 2
  done
  named-checkconf "$server.conf"
}
config root 192.0.2.53 . root
config parent 192.0.2.54 test. test example. example
config child 192.0.2.55 nsec.test. nsec nsec3.test. nsec3 dual.test. dual keydual.test. keydual legacy.example. legacy classicalds.example. classicalds unsigned.example. unsigned optout.example. optout rollover.test. rollover
# Allow the BIND service account to traverse the fixture and read public data.
# Private signing directories and keys retain the restrictive umask above.
chmod 711 /fixture
chmod 644 root.conf parent.conf child.conf
chmod 755 public
chmod 644 public/*
