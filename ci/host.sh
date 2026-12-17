#!/usr/bin/env bash
# A report of a real host, on hosts made for it: a container each, with a Wi-Fi profile and a configuration that hold
# secrets, a log of its own where there is no journal, and the report made as root and as an account with nothing.
# Usage: host.sh [debian|alpine]...    (both by default; docker, and the network for the images)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(( $# )) || set -- debian alpine

for host in "$@"; do
  echo "#### $host"
  case "$host" in
    debian) image=rust:1-bookworm get='apt-get update -qq && apt-get install -y -qq iproute2 util-linux procps > /dev/null 2>&1; useradd -m unit' ;;
    alpine) image=rust:1-alpine get='apk add -q iproute2 setpriv musl-dev; adduser -D unit; echo "Dec 17 10:00:00 host kernel: a line of the log" > /var/log/messages' ;;
    *) echo "host.sh: $host is neither debian nor alpine" >&2; exit 2 ;;
  esac
  docker run --rm -i -v "$root/plugin:/src:ro" -v "yoke-diagnostics-$host:/target" -e CARGO_TARGET_DIR=/target "$image" sh -eu <<IN
$get
mkdir -p /etc/NetworkManager/system-connections /etc/app
printf '[wifi]\nssid=home\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=hunter22\n' > /etc/NetworkManager/system-connections/home.nmconnection
chmod 700 /etc/NetworkManager/system-connections; chmod 600 /etc/NetworkManager/system-connections/home.nmconnection
printf 'user=app\npassword=s3cret\n' > /etc/app/app.conf
cd /src
cargo test --locked --test host --no-run 2>&1 | tee /tmp/built
test="\$(sed -n 's/.*Executable.*(\(.*\))\$/\1/p' /tmp/built)"
chmod -R go+rX /target
echo "== as root"; "\$test" --ignored --nocapture --test-threads 1 as_root
echo "== as an account with nothing"; setpriv --reuid unit --regid unit --clear-groups -- "\$test" --ignored --nocapture --test-threads 1 as_nobody
IN
done
