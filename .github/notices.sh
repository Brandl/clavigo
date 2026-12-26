#!/usr/bin/env bash
# Collect notices from the exact module versions linked on any release target.
set -euo pipefail
export CGO_ENABLED=0 LC_ALL=C
# GoReleaser requires an empty dist/ after its before hooks.
exec >.github/THIRD-PARTY-NOTICES.txt

notices() {
  local name=$1 dir=$2 file
  printf '\n===== %s =====\n' "$name"
  test -s "$dir/LICENSE" || { echo "Missing license: $name" >&2; exit 1; }
  for file in "$dir"/{LICENSE,NOTICE,PATENTS,LICENSE-*,json/LICENSE,mersenne/LICENSE}; do
    [[ ${file##*/} != LICENSE-LOGO && -f $file ]] || continue
    printf '\n--- %s ---\n' "${file#"$dir"/}"
    cat "$file"
  done
}

root=$(go env GOROOT)
notices "Go $(go env GOVERSION)" "$root"
for dir in "$root"/src/vendor/golang.org/x/*; do
  notices "Go vendor: golang.org/x/${dir##*/}" "$dir"
done

for os in linux darwin; do
  for arch in amd64 arm64; do
    GOOS=$os GOARCH=$arch go list -deps -mod=readonly \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' .
  done
done | sort -u | while read -r module version dir; do
  notices "$module $version" "$dir"
done
