#!/bin/sh
# Set rust-version in the [package] section of every Cargo.toml that Git
# tracks. A package without one gets it after its edition (or its name, if
# it has no edition). Virtual manifests and packages that inherit
# rust-version from the workspace are left alone.
#
# usage: bump-msrv.sh 1.95   (run in the repository root)
set -eu

if [ $# -ne 1 ] || ! printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
    echo "usage: $0 MAJOR.MINOR[.PATCH]" >&2
    exit 2
fi
new=$1

git ls-files '*Cargo.toml' | while IFS= read -r f; do
    tmp=$(mktemp)
    awk -v new="$new" '
        function section(line) { sub(/[ \t]*(#.*)?$/, "", line); return line }
        # First pass: what the [package] section holds.
        NR == FNR {
            if ($0 ~ /^\[/) inpkg = (section($0) == "[package]")
            if (inpkg) {
                haspkg = 1
                if ($0 ~ /^rust-version[ \t]*=[ \t]*"/) declared = 1
                else if ($0 ~ /^rust-version[ \t]*[.=]/) inherited = 1
                if ($0 ~ /^edition[ \t]*[.=]/) anchor = "edition"
                else if ($0 ~ /^name[ \t]*=/ && anchor == "") anchor = "name"
            }
            next
        }
        # Second pass: rewrite, touching nothing outside [package].
        FNR == 1 { inpkg = 0; skip = (!haspkg || inherited || (!declared && anchor == "")) }
        skip { print; next }
        /^\[/ { inpkg = (section($0) == "[package]") }
        inpkg && declared && /^rust-version[ \t]*=/ { print "rust-version = \"" new "\""; next }
        { print }
        inpkg && !declared && !added && $0 ~ ("^" anchor "[ \t]*[.=]") { print "rust-version = \"" new "\""; added = 1 }
    ' "$f" "$f" > "$tmp"
    if cmp -s "$f" "$tmp"; then rm -f "$tmp"; else cat "$tmp" > "$f"; rm -f "$tmp"; fi
done
