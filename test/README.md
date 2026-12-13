# Radare2 Regression Test Suite

A set of regression tests for Radare2 (http://radare.org).

Originally based on work by and now in collaboration with pancake.

## Directory Hierarchy

 * db/:          The tests sources
 * unit/:        Unit tests (written in C, using minunit).
 * fuzz/:        Fuzzing helper scripts
 * bins/:        Sample binaries (fetched from the [external repository](https://github.com/radareorg/radare2-testbins))

## Requirements

 * Radare2 installed (and in `$PATH` or set the R2 environment).
 * r2pipe tests require Python and r2pipe (in CI uses python3 and r2pipe from git, but users may be good with latests releases)
 * Valgrind (optional).

The V850 integer and exception matrix can run without binary fixtures:

```sh
R2=/path/to/matching/r2 python3 test/scripts/test-v850-esil.py
```

It checks native ESIL over flat memory, including operand aliases, CPU address
widths, arithmetic flags and nested exception contexts. For uninstalled builds,
configure the library search path as described in `DEVELOPERS.md` too.

On 64-bit Linux, `make -C test r2k` runs the r2k command regressions with a
mock ioctl driver after building and installing radare2. It requires a C
compiler and does not load a kernel module or access kernel memory.

# Usage

 * To run *all* tests, use `make -k all`.
 * To execute only the unit tests use `make -k unit-tests`.
 * Use `r2r -C test -o /tmp/r2r.json db` from the repository root to record
   each test's database path, result and elapsed time in microseconds.
 * To verify FAT prefix reads, extent/lookup costs, damaged chains and 64-bit
   sparse-file reads against compressed testbins images, run `python3 test/scripts/test-fat-io.py` after building.
   It loads this checkout's shared filesystem library; set `R2_FS_LIB` to use
   another matching build.
 * To check Btrfs read-only mounts, extent mappings, sparse reads and metadata
   mirror fallback, run `python3 test/scripts/test-btrfs-io.py` after building.
   It generates images with `mkfs.btrfs`, `mke2fs`, and `btrfs-convert`.
 * To check Btrfs snapshot and backup-root history, shared ranges, and checked
   extraction of compressed data, run `python3 test/scripts/test-btrfs-history.py`.
   It generates an image with `mkfs.btrfs` and adds controlled metadata versions.
   The test requires a build with zlib enabled and also exercises Zstd when available.
 * To check ext2 deleted-inode recovery and damaged block maps, run
   `python3 test/scripts/test-ext2-io.py` after building.
 * To check ext4 extent recovery, checksums, lazy allocation bitmaps and 64-bit
   block addresses, run `python3 test/scripts/test-ext4-io.py` after building.
 * To check ext3/ext4 journal checksums, retained inode versions and guarded free-space recovery,
   run `python3 test/scripts/test-ext-journal.py` after building.
 * To check historical directory names, renamed paths, hard links and ambiguous
   journal ancestry, run `python3 test/scripts/test-ext-names.py` after building.
 * To check NTFS MFT recovery, alternate streams, attribute lists, resident fixups,
   mapping pairs, sparse files and allocation ownership, run
   `python3 test/scripts/test-ntfs-io.py` after building.
 * To check HFS+/HFSX allocation, catalog remnants, overflow mappings, Unicode
   names, hard links, resource forks, attributes and checked recovery, run
   `python3 test/scripts/test-hfsplus-io.py` after building. This also checks
   alternate-header selection, wrapped volumes, conflicting metadata and
   journal transaction history, checksums, wraparound and version isolation.
 * To check classic HFS deleted names, retained threads, fork recovery, file and
   catalog slack, allocation maps and damaged metadata, run
   `python3 test/scripts/test-hfs-io.py` after building. This includes alternate
   MDB fallback, bounded reads and stale or conflicting header copies.
 * To check HTTP sandbox enforcement on a local server, use `make http-sandbox`
   after building and installing this checkout. This requires Python 3 and
   permission to open localhost sockets.
 * To check 9P directory listing limits and recovery after a failed listing,
   run `python3 test/scripts/test-p9-directory.py` from the repository root
   after building. This requires Python 3 and localhost sockets. Set `R2`
   to select another radare2 executable.
 * To check the QuickJS HTTP binding with native socket and curl transports,
   run `python3 test/scripts/test-quickjs-http.py` from the repository root
   after building. This requires QuickJS, networking, Python 3 and localhost
   sockets; the curl transport is tested when curl is installed. Set `R2`
   to select another radare2 executable.
 * To check the JSLinux guest HTTP transport, run
   `python3 test/scripts/test-jslinux-guest-http.py` after building. It uses
   QuickJS and a local filesystem mock of TinyEMU's XHR protocol; it needs
   neither an AI provider nor a running emulator. The PHP relay is tested
   separately with `python3 test/scripts/test-jslinux-http.py` (PHP cURL and
   localhost sockets required).

## Failure Levels

A test can have one of the following results:
* success: The test passed, and that was expected.
* fixed: The test passed, but failure was expected.
* broken: Failure was expected, and happened.
* failed: The test failed unexpectedly. This is a regression.

# Reporting a Bug

Please do not post Radare2 bugs on the r2-regressions github tracker. Instead
use the official r2 tracker:

https://github.com/radareorg/radare2/issues?state=open

# Test Types

There are different types of tests, `asm`, `json` and `cmd`. Those files are located under the `db/` directory.

## Assembly tests

The `asm` are used to verify that the assembler and disassembler for an instruction + arch works properly.

Use `!a "instruction" [offset]` to expect an assembly error.
Use `!d hexbytes [offset]` to expect the disassembler to reject the bytes
as an instruction at that offset. A decode reported as `invalid` also counts
as a rejection.

Both modes run inside r2r with its built-in architecture plugins and accept
`E` (big endian) or `B` (known broken). r2r skips cases whose encoder or decoder
is unavailable. The older `a "instruction" -` syntax checks rejection through
rasm2.

Example tests for `db/asm/*`:

	General format:
	a|d|ad "assembly" hexbytes [offset]
	!a "assembly" [offset]
	!d hexbytes [offset]

		type:
			* a stands for assemble
			* !a stands for expect an assembly error
			* d stands for disassemble
			* !d stands for expect disassembly rejection
			* B stands for broken
			* E stands for cfg.bigendian=true

		offset:
			Some architectures are going to assemble an instruction differently depending
			on the offset it's written to. Optional.

	Examples:
	a "ret" c3
	d "ret" c3
	a "nop" 90 # Assembly is correct
	!a "push 0x100000000" # Assembly must fail
	!d 0f # Truncated x86 instruction
	dB "nopppp" 90 # Disassembly test is broken

	You can merge lines:

	adB "nop" 90

	acts the same as

	aB "nop" 90
	dB "nop" 90

        REQUIRE=cs5 or REQUIRE=cs6 restricts subsequent assembly tests to that
        Capstone major version. REQUIRE= resets the requirement for subsequent
        tests. Use separate expectations for instructions whose output differs.

        The filename is very important. It is used to tell radare which architecture to use.

        Format:
        arch[[_cpu]_bits]

	Example:
	x86_32 means -a x86 -b 32
        arm_v7_64 means what it means


## JSON tests

The JSON tests `db/json` are executed on 3 standard files (1 ELF, 1 MachO, 1 PE). The tests need to be working on the 3 files to pass.

## Commands tests

Example commands tests for the other `db/` folders:

	NAME=test_db
	FILE=bins/elf/ls
	CMDS=<<EOF
	pd 4
	EOF
	EXPECT=<<EOF
            ;-- main:
            ;-- entry0:
            ;-- func.100001174:
            0x100001174      55             Push rbp
            0x100001175      4889e5         Mov  rbp, rsp
            0x100001178      4157           Push r15
	EOF
	RUN

Multiline values use `<<TOKEN` and a closing line beginning with `TOKEN`.
Choose a marker such as `EOF2` when the value has a line beginning with `EOF`.

* **NAME** is the name of the test, it must be unique
* **FILE** is the path or I/O URI of the file used for the test. It defaults to `malloc://512`.
* **ARGS** (optional) are the command line argument passed to r2 (e.g -b 16)
* **CMDS** are the commands to be executed by the test
* **EXPECT** is the expected output of the test
* **BROKEN** (optional) is 1 if the tests is expected to be fail, 0 otherwise
* **TIMEOUT** (optional) is the number of seconds to wait before considering the test timeout
* **REQUIRE** (optional) lists requirements separated by whitespace, commas or semicolons; all must be satisfied. `cs5` and `cs6` select the Capstone major version reported by the tested radare2 executable. Use `cs5+` for Capstone 5 or later. For version-dependent output, pair a `REQUIRE=cs5` test with a `REQUIRE=cs6` test.

You must end the test by adding RUN keyword

# Advices

* For portability reasons Do not use shell pipes, use `~`
* dont use `pd` if not necessary, use `pi`
* All tests use the UTC timezone for consistency.
* User startup scripts are disabled in tests and their child processes. Tests
  for startup scripts can select a fixture with `ENV=R2_RCFILE=...`.

# License

The test files are licensed under GPL 3 (or later).
