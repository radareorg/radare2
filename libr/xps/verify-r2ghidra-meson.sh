#!/bin/sh
# tool-search: repeatable Radare2 XPS r2ghidra release Meson validation; no similar tool. Closest: verify-hub-patch.sh checks source patches, recipe_candidate_build.sh builds scratch candidates, and XPS README docs only describe manual builds.
set -eu

if [ "$#" -ne 2 ]; then
	printf 'usage: %s MESON BUILD_DIR\n' "$0" >&2
	exit 2
fi

meson=$1
build_dir=$2
xps_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root_dir=$(CDPATH= cd -- "$xps_dir/../.." && pwd)

make -C "$xps_dir"
"$meson" setup --reconfigure --buildtype=release "$build_dir" "$root_dir"
SCCACHE_DISABLE=1 "$meson" compile -C "$build_dir" -j2
