#!/usr/bin/env bash
# The watch: this Plugin against what Yoke last published. The newest programs are installed from the module
# proxy, the Plugin is built and taken into try/ by them as anyone's would be, run under a real Core, and asked
# its status; the panel attaches with no screen; and a report is made and read in pages, as a console reads it.
# Usage: watch.sh [results directory]
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
results="${1:-$root/.results}"
mkdir -p "$results" && results="$(cd "$results" && pwd)" # absolute: the script moves into try/
date -u +%Y-%m-%dT%H:%M:%SZ > "$results/started"
CASE=yoke-plugin-diagnostics:the-watch.01

finish() { # <verdict line>...
  printf '%s\n' "$@" | tee "$results/checks.txt"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$results/finished"
  ! grep -qv '^pass' "$results/checks.txt"
  exit $?
}

# Short, since the longest socket path of the instance is computed under it and bounded.
work="$(mktemp -d /tmp/w.XXX)"
trap 'kill ${running:-} 2>/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/r" "$work/state" "$work/config/yoke"
export GOBIN="$work/bin" PATH="$work/bin:$PATH" XDG_RUNTIME_DIR="$work/r" XDG_STATE_HOME="$work/state" XDG_CONFIG_HOME="$work/config"
printf 'install_root: %s\n' "$work/apps" > "$work/config/yoke/manager.conf"
release="$(go list -m -f '{{.Version}}' github.com/yoke-project/yoke@latest)" || finish "FAIL  $CASE — the newest release of yoke cannot be read"
echo "watch: yoke $release"
echo "$release" > "$results/release"
for program in yoke yoke-compose yoke-core yoke-guardian yoke-auth; do
  go install "github.com/yoke-project/yoke/cmd/$program@$release" || finish "FAIL  $CASE — $program $release does not install"
done

cd "$root/try" || finish "FAIL  $CASE — no try/"
yoke-compose remove units.diagnostics > /dev/null 2>&1
rm -f components/plugins/diagnostics manifests/com.yoke.diagnostics.yaml
said="$(yoke-compose add plugin .. --yes 2>&1)" || finish "FAIL  $CASE — the Plugin is not taken under $release: $(tail -n 2 <<<"$said" | tr '\n' ' ')"
yoke-compose set units.diagnostics.args '["--state", "${bind.reports}"]' > /dev/null || finish "FAIL  $CASE — the unit's arguments are not set"

cd "$root" || exit 1
yoke app run --from try > "$work/run.log" 2>&1 &
running=$!
for _ in $(seq 1 30); do
  grep -q 'is observable' "$work/run.log" && break
  sleep 1
done
grep -q 'is observable' "$work/run.log" || finish "FAIL  $CASE — the instance did not come up under $release: $(tail -n 3 "$work/run.log" | tr '\n' ' ')"
instance="$(sed -n '1s/ runs .*//p' "$work/run.log" | head -n 1)"

grant() { yoke plugin grant com.yoke.diagnostics "$2" --instance "$1" > /dev/null || { echo "the grant of $2 was refused"; return 1; }; }

# std: yoke-plugin-diagnostics:the-watch.01
probe() { # <instance>; says why on a failure
  for c in query.diagnostics.status.answer stream.diagnostics.status.publish query.diagnostics.crashes.answer; do grant "$1" "$c" || return 1; done
  yoke unit restart diagnostics --instance "$1" > /dev/null || { echo "the unit did not restart"; return 1; }
  sleep 3
  local said
  said="$(yoke unit ask diagnostics diagnostics.status --instance "$1" 2>&1)" || { echo "the question was refused: $said"; return 1; }
  grep -q '"refuses":null' <<<"$said" || { echo "no report can be made: $said"; return 1; }
  grep -q '"crashes":{' <<<"$said" || { echo "the crashes are not said: $said"; return 1; }
  said="$(yoke unit ask diagnostics diagnostics.crashes --instance "$1" 2>&1)" || { echo "the crashes were refused: $said"; return 1; }
}
if probe "$instance" > "$work/why"; then verdict="pass  $CASE"; else verdict="FAIL  $CASE — under $release: $(cat "$work/why")"; fi

# The panel in try/ui, built against the published library and run with no screen — X under Xvfb, drawn by
# Slint's software renderer — on the application's channel `panel` of the same instance. It attaches when it
# says so; it says so on stderr as in its window, which xvfb-run hands on as its own output.
PANEL=yoke-plugin-diagnostics:the-watch.02
# std: yoke-plugin-diagnostics:the-watch.02
panel() { # <instance>; says why on a failure
  command -v xvfb-run > /dev/null || { echo "xvfb-run is not on this host"; return 1; }
  local built
  built="$(cd "$root/try/ui" && CARGO_TARGET_DIR="$work/ui" cargo build --release --locked 2>&1)" || { echo "the panel does not build: $(tail -n 2 <<<"$built" | tr '\n' ' ')"; return 1; }
  SLINT_BACKEND=winit-software timeout 80 xvfb-run -a "$work/ui/release/diagnostics-ui" --instance "$1" --channel panel --save-to "$work" > "$work/panel.log" 2>&1 &
  local shown=$!
  for _ in $(seq 1 60); do
    grep -q 'diagnostics-ui: Attached' "$work/panel.log" && break
    sleep 1
  done
  kill "$shown" 2>/dev/null
  wait "$shown" 2>/dev/null
  grep -q 'diagnostics-ui: Attached' "$work/panel.log" || { echo "the panel did not attach: $(tail -n 3 "$work/panel.log" | tr '\n' ' ')"; return 1; }
}
if panel "$instance" > "$work/why"; then verdict2="pass  $PANEL"; else verdict2="FAIL  $PANEL — under $release: $(cat "$work/why")"; fi

# A report made by a command, followed in the status, and read in pages smaller than it by the application's own
# fetcher, as a console does: whole, a gzip'd tar, with its index.
REPORT=yoke-plugin-diagnostics:the-watch.03
# std: yoke-plugin-diagnostics:the-watch.03
report() { # <instance>; says why on a failure
  for c in command.diagnostics.create.accept query.diagnostics.read.answer query.diagnostics.reports.answer; do grant "$1" "$c" || return 1; done
  yoke unit restart diagnostics --instance "$1" > /dev/null || { echo "the unit did not restart"; return 1; }
  sleep 3
  local built said
  built="$(cd "$root/try/fetch" && CARGO_TARGET_DIR="$work/fetch" cargo build --release --locked 2>&1)" || { echo "the fetcher does not build: $(tail -n 2 <<<"$built" | tr '\n' ' ')"; return 1; }
  said="$("$work/fetch/release/fetch" --instance "$1" --channel panel --unit diagnostics --page 65536 --out "$work/report.tar.gz" 2>&1)" || { echo "the report was not read: $said"; return 1; }
  echo "$said" >&2
  grep -q 'pages of 64 KiB' <<<"$said" || { echo "the report was not read in pages: $said"; return 1; }
  tar tzf "$work/report.tar.gz" > "$work/listed" 2>&1 || { echo "what was read is not a tar.gz: $(head -n 2 "$work/listed")"; return 1; }
  grep -q '/index.json$' "$work/listed" || { echo "the report has no index"; return 1; }
  [[ "$(wc -c < "$work/report.tar.gz")" -gt 65536 ]] || { echo "the report fits one page, and the pages were not tried"; return 1; }
}
if report "$instance" > "$work/why"; then verdict3="pass  $REPORT"; else verdict3="FAIL  $REPORT — under $release: $(cat "$work/why")"; fi

kill -INT "$running" 2>/dev/null
for _ in $(seq 1 30); do kill -0 "$running" 2>/dev/null || break; sleep 1; done
finish "$verdict" "$verdict2" "$verdict3"
