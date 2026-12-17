#!/usr/bin/env bash
# Runs the application on a local Core, grants the Plugin what its Manifest declares, and opens the panel
# attached to the channel `panel`. Closing the panel, or an interrupt, stops everything.
#
# The Plugin runs as this account, so a report holds what this account may read, and the crashes listed are those
# the journal shows it. As root, or with CAP_DAC_READ_SEARCH, it reads everything.
#
# Usage: run.sh [--read-only] [--follow [--seconds N]] [--fetch [fetch's arguments]...]
#   --read-only   grants the questions, the stream and the occurrence, and no command
#   --follow      in place of the panel, prints every answer, frame and event of the unit as one line each
#   --fetch       in place of the panel, has a report made and reads it in pages into ./report.tar.gz, saying how
#                 long it took; what follows goes to the fetcher (--parts, --log-mib, --page, --core)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
plugin=com.yoke.diagnostics unit=diagnostics
manifest="$here/../plugin/$plugin.yaml"
read_only="" mode=panel follow_args=() fetch_args=()
while (( $# )); do
  case "$1" in
    --read-only) read_only=1 ;;
    --follow) mode=follow ;;
    --seconds) follow_args+=(--seconds "$2"); shift ;;
    --fetch) mode=fetch; shift; fetch_args=("$@"); break ;;
    *) echo "run.sh: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

# The Plugin as the application carries it, built from ../plugin whenever it changed.
cargo build --release --quiet --manifest-path "$here/../plugin/Cargo.toml"
mkdir -p "$here/components/plugins"
if ! cmp -s "$here/../plugin/target/release/$unit" "$here/components/plugins/$unit"; then
  cp "$here/../plugin/target/release/$unit" "$here/components/plugins/$unit"
  cp "$manifest" "$here/manifests/"
fi
yoke-compose set "units.$unit.digest" "sha256:$(sha256sum "$here/components/plugins/$unit" | cut -d' ' -f1)" --dir "$here" > /dev/null
case "$mode" in
  follow) cargo build --release --quiet --manifest-path "$here/follow/Cargo.toml" ;;
  fetch) cargo build --release --quiet --manifest-path "$here/fetch/Cargo.toml" ;;
  *) cargo build --release --quiet --manifest-path "$here/ui/Cargo.toml" ;;
esac

log="$(mktemp)"
yoke app run --from "$here" > "$log" 2>&1 &
run=$!
trap 'kill -INT "$run" 2>/dev/null; wait "$run" 2>/dev/null; rm -f "$log"' EXIT
until grep -q 'is observable' "$log"; do
  kill -0 "$run" 2>/dev/null || { cat "$log" >&2; exit 1; }
  sleep 0.3
done
instance="$(sed -n '1s/ runs .*//p' "$log")"
export YOKE_INSTANCE="$instance"

# A run's instance starts with nothing granted; a grant reaches the unit at its next admission.
for capability in $(sed -n 's/^  - name: //p' "$manifest"); do
  [[ -n "$read_only" && "$capability" == command.* ]] && continue
  yoke plugin grant "$plugin" "$capability" > /dev/null
done
yoke unit restart "$unit" > /dev/null
sleep 1
case "$mode" in
  panel)
    echo "run.sh: $instance runs; the panel attaches to its channel panel" >&2
    "$here/ui/target/release/diagnostics-ui" --instance "$instance" --channel panel --unit "$unit"
    ;;
  fetch)
    "$here/fetch/target/release/fetch" --instance "$instance" --channel panel --unit "$unit" --out "$here/report.tar.gz" "${fetch_args[@]}"
    ;;
  follow)
    for q in diagnostics.status diagnostics.parts diagnostics.reports diagnostics.crashes; do follow_args+=(--ask "$q"); done
    echo "run.sh: $instance runs; commands go with: YOKE_INSTANCE=$instance yoke unit command $unit <type> --input -" >&2
    "$here/follow/target/release/follow" --instance "$instance" --channel panel --unit "$unit" --stream diagnostics.status "${follow_args[@]}"
    ;;
esac
