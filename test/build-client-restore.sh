#!/bin/bash
# Run with bash test/build-client-restore.sh. Never invoke the real build.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "$root/.client restore.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"

# Simulate the inline Python edits and fail only the middle restore copy.
cat > "$work/bin/python3" <<'SH'
#!/bin/bash
set -eu
shift
for file in "$@"; do
  echo modified > "$file"
done
SH
cat > "$work/bin/cp" <<'SH'
#!/bin/bash
if [[ $FAIL_RESTORE == yes && $1 == "$TMPDIR"/*/package.json ]]; then
  echo 'simulated copy failure' >&2
  exit 5
fi
exec "$REAL_CP" "$@"
SH
chmod +x "$work/bin/python3" "$work/bin/cp"
export REAL_CP="$(command -v cp)"

run_case() (
  set -e
  build_status=$1
  fail_restore=$2
  expected=$3
  dir="$work/case $build_status $fail_restore"
  mkdir -p "$dir/tmp" "$dir/src/util" "$dir/src/interface"
  cd "$dir"
  cp "$root/build-client.sh" .
  echo logger > src/util/logger.ts
  echo package > package.json
  echo starter > src/interface/starter.ts
  cat > build.sh <<'SH'
set -eu
for file in src/util/logger.ts package.json src/interface/starter.ts; do
  grep -qx modified "$file"
done
touch build-ran
if [[ $FAIL_RESTORE == directory ]]; then
  mv package.json edited.json
  mkdir package.json
fi
exit "$BUILD_STATUS"
SH
  status=0
  PATH="$work/bin:$PATH" TMPDIR="$dir/tmp" BUILD_STATUS="$build_status" FAIL_RESTORE="$fail_restore" \
    bash ./build-client.sh >log 2>&1 || status=$?
  shopt -s nullglob
  snapshots=(tmp/yasa2-client-build.*)
  echo "build=$build_status fail_restore=$fail_restore exit=$status expected=$expected snapshots=${#snapshots[@]}"
  [[ -f build-ran && $status == "$expected" ]] || { cat log; exit 1; }
  grep -qx logger src/util/logger.ts
  grep -qx starter src/interface/starter.ts
  if [[ $fail_restore != no ]]; then
    [[ ${#snapshots[@]} == 1 ]]
    backup="${snapshots[0]}"
    if [[ $fail_restore == directory ]]; then
      [[ -d package.json && ! -e package.json/package.json ]]
    else
      grep -qx modified package.json
    fi
    grep -qx package "$backup/package.json"
    grep -qx logger "$backup/logger.ts"
    grep -qx starter "$backup/starter.ts"
    grep -Fq "$dir/$backup" log
    grep -Fq "$dir/package.json" log
  else
    [[ ${#snapshots[@]} == 0 ]]
    grep -qx package package.json
  fi
)

failures=0
for scenario in '0 no 0' '37 no 37' '0 yes 1' '37 yes 37' '0 directory 1'; do
  read -r build restore expected <<< "$scenario"
  set +e
  run_case "$build" "$restore" "$expected"
  result=$?
  set -e
  failures=$((failures + result))
done
exit "$failures"
