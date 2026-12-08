#!/bin/sh
# Independent classical DNSSEC fixture; adapted from 3aba5544.
set -eu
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
leaf unsigned unsigned.test.
printf 'alias IN CNAME www.nsec3.test.\n' >> nsec/unsigned
sign_zone nsec nsec.test. nsec ECDSAP256SHA256
sign_zone nsec3 nsec3.test. nsec3 ECDSAP256SHA256
named-checkzone unsigned.test. unsigned/unsigned
cp unsigned/unsigned public/unsigned.zone
delegate test nsec nsec.test.
delegate test nsec3 nsec3.test.
delegate test unsigned unsigned.test.
sign_zone test test. nsec ECDSAP256SHA256
printf 'test. IN NS ns.test.\nns.test. IN A 192.0.2.54\n' >> root/unsigned
cat test/ds >> root/unsigned
sign_zone root . nsec ECDSAP256SHA256

config() {
  server=$1
  address=$2
  shift 2
  mkdir "run-$server"
  chown bind "run-$server"
  cat > "$server.conf" <<EOF
options {
    directory "/fixture/run-$server";
    listen-on port 53 { $address; };
    listen-on-v6 { none; };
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
config parent 192.0.2.54 test. test
config child 192.0.2.55 nsec.test. nsec nsec3.test. nsec3 unsigned.test. unsigned
chmod 711 /fixture
chmod 644 root.conf parent.conf child.conf
chmod 755 public
chmod 644 public/*
