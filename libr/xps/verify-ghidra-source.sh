#!/bin/sh
# tool-search: Ghidra's Gradle source build needs its full sparse-project set and a local dependency directory; no existing Radare2 helper covers this.
set -eu

usage() {
	printf 'usage: %s GHIDRA_SOURCE [RELEASE_ZIP] [GRADLE_TASK [GRADLE_ARGS...]]\n' "$0" >&2
}

if [ "$#" -lt 1 ]; then
	usage
	exit 2
fi

source_dir=$1
shift
release_zip=
task=tasks
if [ "$#" -gt 0 ]; then
	case "$1" in
		*.zip)
			release_zip=$1
			shift
			;;
		*)
			task=$1
			shift
			;;
	esac
fi
if [ "$#" -gt 0 ]; then
	task=$1
	shift
fi

if [ ! -d "$source_dir/Ghidra" ] || [ ! -f "$source_dir/settings.gradle" ] || [ ! -x "$source_dir/gradlew" ]; then
	printf 'not a Ghidra Gradle source checkout: %s\n' "$source_dir" >&2
	exit 2
fi
source_dir=$(CDPATH= cd -- "$source_dir" && pwd)

git -C "$source_dir" sparse-checkout set --no-cone \
	'/Ghidra/**' '/GhidraBuild/**' '/GhidraDocs/**' '/GPL/**' \
	'/gradle/**' '/eclipse/**' '/docker/**' '/gradlew' \
	'/build.gradle' '/settings.gradle' '/gradle.properties' '/LICENSE' \
	'/NOTICE' '/licenses/**'

mkdir -p "$source_dir/dependencies/flatRepo"
flat_repo="$source_dir/dependencies/flatRepo"
tlb="$source_dir/dependencies/Debugger-agent-dbgeng/dbgmodel.tlb"
if [ -n "$release_zip" ]; then
	if [ ! -f "$release_zip" ]; then
		printf 'release zip does not exist: %s\n' "$release_zip" >&2
		exit 2
	fi
	source_version=$(sed -n 's/^application.version=//p' "$source_dir/Ghidra/application.properties" | head -n 1)
	source_tag=$(git -C "$source_dir" describe --tags --exact-match HEAD 2>/dev/null || true)
	release_properties=$(unzip -Z1 "$release_zip" | grep -E '^[^/]+/Ghidra/application\.properties$' | head -n 1 || true)
	if [ -z "$source_version" ] || [ -z "$source_tag" ] || [ "$source_tag" != "Ghidra_${source_version}_build" ] || [ -z "$release_properties" ]; then
		printf 'source must be an exact Ghidra release tag and the archive must include application.properties.\n' >&2
		exit 2
	fi
	release_version=$(unzip -p "$release_zip" "$release_properties" | sed -n 's/^application.version=//p' | head -n 1)
	if [ "$release_version" != "$source_version" ]; then
		printf 'release archive version %s does not match source tag %s.\n' "$release_version" "$source_tag" >&2
		exit 2
	fi
	jar_entries=$(unzip -Z1 "$release_zip" | grep -E '\.jar$' || true)
	if [ -z "$jar_entries" ]; then
		printf 'release zip contains no JAR files.\n' >&2
		exit 2
	fi
	for entry in $jar_entries; do
		base=${entry##*/}
		target="$flat_repo/$base"
		if [ -e "$target" ]; then
			release_check=$(unzip -p "$release_zip" "$entry" | cksum | cut -d' ' -f1,2)
			existing_check=$(cksum "$target" | cut -d' ' -f1,2)
			if [ "$release_check" != "$existing_check" ]; then
				printf 'release contains different JARs with the same name: %s\n' "$base" >&2
				exit 2
			fi
			continue
		fi
		unzip -p "$release_zip" "$entry" > "$target"
		if [ ! -s "$target" ]; then
			printf 'extracted JAR is empty: %s\n' "$base" >&2
			exit 2
		fi
	done
	package_entries=$(unzip -Z1 "$release_zip" | grep -E '/pypkg/dist/[^/]+\.(whl|tar\.gz)$' || true)
	for entry in $package_entries; do
		module_path=${entry#*/Ghidra/}
		module=${module_path%%/pypkg/dist/*}
		module=${module##*/}
		base=${entry##*/}
		target="$source_dir/dependencies/$module/$base"
		mkdir -p "$(dirname -- "$target")"
		unzip -p "$release_zip" "$entry" > "$target"
		if [ ! -s "$target" ]; then
			printf 'extracted Python dependency is empty: %s\n' "$entry" >&2
			exit 2
		fi
	done
	extension_entry=$(unzip -Z1 "$release_zip" | grep 'SymbolicSummaryZ3\.zip$' | head -n 1 || true)
	if [ -z "$extension_entry" ]; then
		printf 'release zip has no SymbolicSummaryZ3 extension archive.\n' >&2
		exit 2
	fi
	extension_archive=$(mktemp)
	cleanup_extension_archive() {
		if [ -f "$extension_archive" ]; then
			unlink "$extension_archive"
		fi
	}
	trap cleanup_extension_archive EXIT HUP INT TERM
	unzip -p "$release_zip" "$extension_entry" > "$extension_archive"
	if [ ! -s "$extension_archive" ]; then
		printf 'extracted SymbolicSummaryZ3 archive is empty.\n' >&2
		exit 2
	fi
	unzip -p "$extension_archive" SymbolicSummaryZ3/lib/com.microsoft.z3.jar > "$flat_repo/com.microsoft.z3.jar"
	if [ ! -s "$flat_repo/com.microsoft.z3.jar" ]; then
		printf 'SymbolicSummaryZ3 archive has no com.microsoft.z3.jar.\n' >&2
		exit 2
	fi
	native_entries=$(unzip -Z1 "$extension_archive" | grep -E '^SymbolicSummaryZ3/os/[^/]+/[^/]+$' || true)
	for entry in $native_entries; do
		relative=${entry#SymbolicSummaryZ3/os/}
		target="$source_dir/dependencies/SymbolicSummaryZ3/os/$relative"
		mkdir -p "$(dirname -- "$target")"
		unzip -p "$extension_archive" "$entry" > "$target"
		if [ ! -s "$target" ]; then
			printf 'extracted Z3 runtime file is empty: %s\n' "$relative" >&2
			exit 2
		fi
	done
fi
if [ ! -s "$tlb" ]; then
	if [ -z "$release_zip" ]; then
		printf 'Ghidra requires the prebuilt dbgmodel.tlb; pass the matching release zip.\n' >&2
		exit 2
	fi
	entry=$(unzip -Z1 "$release_zip" | grep '/Debugger-agent-dbgeng/.*/dbgmodel\.tlb$' | head -n 1 || true)
	if [ -z "$entry" ]; then
		printf 'release zip has no dbgmodel.tlb for Debugger-agent-dbgeng.\n' >&2
		exit 2
	fi
	mkdir -p "$(dirname -- "$tlb")"
	unzip -p "$release_zip" "$entry" > "$tlb"
	if [ ! -s "$tlb" ]; then
		printf 'extracted dbgmodel.tlb is empty.\n' >&2
		exit 2
	fi
fi

# Ghidra 12.2's documented init task fails at :Doclets; projects runs the same fetch script.
(
	cd "$source_dir"
	JAVA_HOME=${JAVA_HOME:-} PATH="${JAVA_HOME:+$JAVA_HOME/bin:}$PATH" \
		./gradlew -I gradle/support/fetchDependencies.gradle projects --no-daemon
)

module_dirs=$(git -C "$source_dir" ls-tree -r -d --name-only HEAD:Ghidra | cut -d/ -f1-2 | sort -u | grep -c '/.*' || true)
gradle_modules=$(git -C "$source_dir" ls-tree -r --name-only HEAD:Ghidra | grep -c '/build.gradle$' || true)
printf 'Ghidra source population: %s module directories; %s Gradle modules.\n' "$module_dirs" "$gradle_modules"

(
	cd "$source_dir"
	JAVA_HOME=${JAVA_HOME:-} PATH="${JAVA_HOME:+$JAVA_HOME/bin:}$PATH" \
		./gradlew "$task" "$@" --no-daemon
)
