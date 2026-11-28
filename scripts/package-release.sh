#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf 'Usage: %s <version> [new-output-directory]\n' "$0" >&2
    exit 2
fi

version=$1
if ! printf '%s\n' "$version" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
    printf 'Expected a version like v1.1 or v1.2.0.\n' >&2
    exit 2
fi
# grep matches lines, so reject multiline input even if one line is a version.
case "$version" in
    *[!v0-9.]*)
        printf 'Version contains unexpected characters.\n' >&2
        exit 2
        ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
    checksum() { sha256sum "$@"; }
elif command -v shasum >/dev/null 2>&1; then
    checksum() { shasum -a 256 "$@"; }
else
    printf 'Either sha256sum or shasum is required.\n' >&2
    exit 1
fi

root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
out=${2:-"$root/dist/$version"}
case "$out" in
    /*) ;;
    *) out="$(pwd)/$out" ;;
esac

mkdir -p "$(dirname "$out")"
if ! mkdir "$out"; then
    printf 'Choose a new output directory; existing files will not be replaced.\n' >&2
    exit 1
fi
work=$(mktemp -d "$out/.build.XXXXXX")
cleanup() {
    rm -f "$work/mitre-explorer"
    rmdir "$work"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

cd "$root"
set --
for os in darwin linux; do
    for arch in arm64 amd64; do
        archive="mitre-explorer-$version-$os-$arch.tar.gz"
        printf 'Building %s/%s\n' "$os" "$arch"
        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
            -ldflags "-X main.version=$version" -o "$work/mitre-explorer" .
        COPYFILE_DISABLE=1 tar -czf "$out/$archive" -C "$work" mitre-explorer
        set -- "$@" "$archive"
    done
done

cd "$out"
checksum "$@" > SHA256SUMS
printf 'Wrote %s\n' "$out"
