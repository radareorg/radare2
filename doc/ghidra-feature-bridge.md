# Ghidra feature bridge

This checkout embeds the official `r2ghidra` plugin as an XPS static plugin.
It brings Ghidra's native decompiler into radare2; it does not port the full
Ghidra application or its feature set.

## Build

Initialize the pinned submodule and enable it in the local XPS configuration:

```sh
git submodule update --init --recursive
printf '%s\n' 'EXTERNAL_PLUGINS+=r2ghidra' >> libr/xps/config.mk
make -C libr/xps
make -C libr/xps/p/r2ghidra/r2plugin prepare
./configure
make -j2
```

The local `libr/xps/config.mk` is ignored by git. The example file lists
`r2ghidra` as an optional plugin. XPS output files are generated; do not edit
them by hand. On POSIX builds, Radare2's XPS integration supplies zlib's
`HAVE_UNISTD_H` define for Make and Meson, so the submodule can stay on the
upstream `r2ghidra` repository. The Meson path also passes Radare2's SDB
headers to the plugin's C and C++ sources. After creating a Meson build
directory, use this release-mode check to regenerate XPS and compile:

```sh
libr/xps/verify-r2ghidra-meson.sh meson build
```

To verify the static plugin, run:

```sh
./binr/radare2/radare2 -q -c 'Lc~r2ghidra' --
```

Use the installed `r2ghidra-sleigh` package when a binary's language is not
among the processor definitions already available to the checkout.

For a source-backed Ghidra 12.2 population and distribution check, pass an
upstream source checkout and its matching public release archive. The helper
requires the exact `Ghidra_<version>_build` source tag and checks that the
archive's embedded application version matches. Verify the archive checksum
against the release publisher before using it; the helper does not fetch or
authenticate release assets.

```sh
libr/xps/verify-ghidra-source.sh /path/to/ghidra-src /path/to/ghidra_12.2_PUBLIC_20261016.zip buildGhidra
```

Use `assembleAll` instead of `buildGhidra` when a local install tree is needed
under `build/dist/ghidra_12.2_DEV`. This validates the Ghidra source build; it
does not establish feature parity with the Ghidra application.

## What the bridge supplies

The plugin exposes Ghidra decompilation through radare2 commands such as
`pdg`, `pdgj`, and `pdgx`, and uses Sleigh processor specifications for its
language model. Radare2 remains responsible for loading files, managing
analysis state, commands, and the interactive interface. The decompiler uses
that state as input; it is not a Ghidra project or UI embedded in radare2.

| Ghidra capability area | Coverage in this checkout |
| --- | --- |
| Native decompiler and p-code based analysis | Integrated through pinned `r2ghidra` |
| Processor language specifications | Available through Sleigh definitions; coverage depends on installed definitions |
| File loading, radare2 analysis, symbols, xrefs, and navigation | Supplied by radare2; not a port of Ghidra's corresponding implementation |
| Ghidra project database and desktop UI | Not included |
| Ghidra debugger, scripting environment, extension manager, and team collaboration | Not included |
| Ghidra version tracking, firmware tools, and application-specific workflows | Not included |

This bridge provides a native decompilation path. Full Ghidra feature parity
would require separate integrations for the other application subsystems.
