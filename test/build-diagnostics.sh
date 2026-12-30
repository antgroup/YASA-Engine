#!/usr/bin/env bash
# Run with bash test/build-diagnostics.sh. No downloads or release tooling needed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin" "$work/scripts" "$work/tmp dir"
cd "$work"
export TMPDIR="$work/tmp dir"
cp "$root/build.sh" .
echo 'exit 0' > scripts/download-better-sqlite3-native.sh
cat > bin/tool <<'SH'
#!/usr/bin/env bash
set -eu
stage="$(basename "$0") $*"
echo "$stage" >> calls
if [[ $stage == "$FAIL" || $stage == "$FAIL "* && $FAIL != 'npx tsc' ]]; then
    echo 'diagnostic from stdout'
    echo 'diagnostic from stderr' >&2
    exit 17
fi
echo 'quiet on success'
if [[ $stage == 'npx pkg '* ]]; then
    for target in linux-x64 macos-x64 macos-arm64; do
        touch "yasa-engine-$target"
        dir="native/better-sqlite3/${target/macos/darwin}"
        mkdir -p "$dir"
        touch "$dir/better_sqlite3.node"
    done
fi
SH
for tool in npm npx node; do cp bin/tool "bin/$tool"; chmod +x "bin/$tool"; done
export PATH="$work/bin:$PATH"
failed=0
for stage in 'npm install' 'npx tsc --noEmit' 'node check-requires.js' 'npm run test-all' 'npx tsc' 'npx pkg'; do
    : > calls
    if FAIL="$stage" bash build.sh >out 2>err; then echo "unexpected success: $stage"; exit 1; fi
    if [[ $(grep -c 'diagnostic from stdout' err) == 1 && $(grep -c 'diagnostic from stderr' err) == 1 ]] &&
        ! grep -q 'quiet on success' out err && [[ $(tail -1 calls) == "$stage"* && -z $(ls -A "$TMPDIR") ]]; then
        echo "PASS $stage"
    else
        echo "FAIL $stage"; cat err; failed=1
    fi
done
FAIL=none bash build.sh >out 2>err
if grep -q 'quiet on success' out err; then exit 1; fi
[[ ! -e dist && -f yasa-engine-linux-x64.native/better-sqlite3.node && -z $(ls -A "$TMPDIR") ]]
echo 'PASS successful packaging'
exit "$failed"
