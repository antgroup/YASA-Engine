#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p lib k2 classes
if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
fetch() {
  local dir=$1 group=$2 artifact=$3 version=$4 dest="$1/$3.jar"
  local rel="$group/$artifact/$version/$artifact-$version.jar" hash tmp base
  hash=$(awk -v f="$dest" '$2==f {print $1}' SHA256SUMS K2-SHA256SUMS)
  [[ -n "$hash" ]] || return 1
  if [[ -f "$dest" ]]; then echo "$hash  $dest" | sha256sum --check --status || { echo "Checksum failure: $dest" >&2; return 1; }; return; fi
  if [[ "$dir" == k2 && -f "lib/$artifact.jar" ]] && echo "$hash  lib/$artifact.jar" | sha256sum --check --status; then
    cp "lib/$artifact.jar" "$dest"; return
  fi
  if [[ -n "${KOTLIN_JAR_CACHE:-}" && -f "$KOTLIN_JAR_CACHE/$dest" ]]; then
    echo "$hash  $KOTLIN_JAR_CACHE/$dest" | sha256sum --check --status
    cp "$KOTLIN_JAR_CACHE/$dest" "$dest"; return
  fi
  [[ "${KOTLIN_OFFLINE:-0}" != 1 ]] || { echo "Missing offline artifact: $dest" >&2; return 1; }
  tmp=$(mktemp "$dest.XXXXXX")
  for base in https://maven-central.storage-download.googleapis.com/maven2 https://repo.maven.apache.org/maven2; do
    if curl --retry 1 --max-time 240 -fsSL "$base/$rel" -o "$tmp" && echo "$hash  $tmp" | sha256sum --check --status; then
      mv "$tmp" "$dest"; return
    fi
  done
  unlink "$tmp"
  echo "No verified download for $dest" >&2; return 1
}
for dir in lib k2; do
  version=1.9.25
  if [[ $dir == k2 ]]; then version=2.2.21; fi
  pids=()
  for artifact in kotlin-compiler-embeddable kotlin-stdlib kotlin-script-runtime kotlin-daemon-embeddable; do
    fetch "$dir" org/jetbrains/kotlin "$artifact" "$version" & pids+=($!)
  done
  for pid in "${pids[@]}"; do wait "$pid"; done
  fetch "$dir" org/jetbrains/kotlin kotlin-reflect 1.6.10
  fetch "$dir" com/google/code/gson gson 2.11.0
  fetch "$dir" org/jetbrains annotations 13.0
done
fetch lib org/jetbrains/intellij/deps trove4j 1.0.20200330
fetch k2 org/jetbrains/kotlinx kotlinx-coroutines-core-jvm 1.8.0
sha256sum -c SHA256SUMS K2-SHA256SUMS
javac -proc:none -source 17 -target 17 -cp 'lib/*' -d classes SourceExpressions.java KotlinFrontend.java
javac -proc:none -source 17 -target 17 -cp 'k2/*' -d classes JvmFrontend.java
mkdir -p classes/fir
javac -proc:none -source 17 -target 17 -cp 'k2/*' -d classes/fir SourceExpressions.java FirFrontend.java JavaSource.java
