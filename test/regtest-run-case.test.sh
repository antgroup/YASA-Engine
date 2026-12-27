#!/usr/bin/env bash
set -eu

runner="$(cd "$(dirname "$0")/.." && pwd)/scripts/regtest-run-case.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export ENGINE_DIR="$tmp"
mkdir -p "$tmp/cases/demo/demo"
echo '{"checkerPackIds":["demo"],"language":"php","ruleConfigFile":"rules.json"}' > "$tmp/cases/demo/demo.config"
echo '{}' > "$tmp/cases/demo/rules.json"

# Stand in for the timed command without requiring BSD time or an engine build.
function /usr/bin/time {
  [[ "$1" == -l && "$2" == node ]] || return 98
  return "$expected"
}

for expected in 0 37; do
  actual=0
  output=$(source "$runner" demo "report-$expected" cases) || actual=$?
  if [[ "$actual" != "$expected" || "${output##*$'\n'}" != "[regtest] exit=$expected" ]]; then
    echo "expected exit $expected, got $actual. Output: $output" >&2
    exit 1
  fi
done
