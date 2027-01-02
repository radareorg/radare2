Benchmark testsuite
===================

Run `make` and compare results with runs of previous commits.

Generated CSV results are local artifacts and are ignored by Git.

## String pools

After building radare2, run `make -C test/bench strpool` and then:

```sh
LD_LIBRARY_PATH="$PWD/libr/util" DYLD_LIBRARY_PATH="$PWD/libr/util" test/bench/strpool
```

The benchmark checks returned positions and reports total microseconds and
index bytes for distinct appends, duplicate appends, rebuilding a duplicate
pool after `r_strpool_lock`, and distinct deduplicating adds. It runs increasing
pool sizes to expose quadratic rebuilds. Append timings include string copying
and, for distinct names, formatting. Rebuild timings include only the first
lookup after releasing the index. Append-only index bytes are measured before
any lookup. These are synthetic timings, not whole-application measurements.

For a before/after comparison, copy the original utility library to a separate
directory before rebuilding and select it with the same library-path variables.
Use identical library build flags and repeat runs to account for timing noise.
Remove the executable with `make -C test/bench clean-strpool`.

## ANSI cropping

`ansi_crop.c` compares two built versions of `r_str_ansi_crop`. Preserve the
original utility library before rebuilding with the patch. Build both versions
with the same compiler and optimization flags; for example, configure with
`./configure CFLAGS=-O2`, then run `make -j2` from the repository root.

From `test/bench`, on macOS:

```sh
make ansi_crop
./ansi_crop /tmp/libr_util-before.dylib ../../libr/util/libr_util.dylib
```

On Linux, use the corresponding `.so` paths and set
`LD_LIBRARY_PATH=../../libr/util` for the benchmark executable. Keep copies of
the actual library files, since symlinks into a rebuilt checkout change with it.
The benchmark rejects two paths resolving to the same function.

Each dataset is checked for identical output before timing. The timed work is
one crop plus `free`, including the crop's allocation. Inputs are prepared
outside timing. Each case calibrates its iteration count against the baseline,
then alternates execution order over seven trials and reports median nanoseconds
per call. Datasets cover empty/short strings, panel titles, plain and colored
panels, scrolling, UTF-8, dense color changes, a 1 MiB line, and the top/bottom
of a 10,000-line buffer. These are function timings, not whole-application FPS.
Remove the benchmark executable with `make clean-ansi-crop`.

### Recorded comparison (2026-10-19)

Apple M1 Max, macOS 27.0.1, Apple clang 21.0.0, `-O2`. Both libraries were built
from the root in the same isolated source tree, starting at `c2da12582c` and
then applying the crop patch. The normal checkout's build flags were unchanged.

| Case | Input bytes | Before ns/call | After ns/call | Speedup |
| --- | ---: | ---: | ---: | ---: |
| Empty | 0 | 15.9 | 20.2 | 0.79x |
| Short ASCII | 3 | 27.5 | 24.5 | 1.12x |
| ASCII title | 32 | 120.5 | 63.6 | 1.90x |
| ANSI title | 54 | 157.5 | 81.3 | 1.94x |
| ASCII panel | 3,320 | 7,541.2 | 3,640.1 | 2.07x |
| ANSI panel | 4,400 | 9,915.8 | 4,644.6 | 2.13x |
| ANSI panel with scroll offsets | 4,400 | 11,245.2 | 5,139.6 | 2.19x |
| Uncropped ASCII | 3,320 | 13,830.8 | 6,606.4 | 2.09x |
| UTF-8 panel | 4,160 | 7,361.1 | 4,661.9 | 1.58x |
| Dense ANSI | 1,640 | 3,317.4 | 2,225.4 | 1.49x |
| Long line | 1,048,576 | 865,990 | 82,520 | 10.49x |
| Large buffer, top 25 rows | 1,100,000 | 470,800 | 33,080 | 14.23x |
| Large buffer, bottom 25 rows | 1,100,000 | 1,525,310 | 175,390 | 8.70x |

The empty-input case regresses by 4.3 ns. The implementation removes ten lines
(90 to 80), uses `strlen`/`strchr` for sizing and skipped text, bypasses Unicode
width decoding for ASCII, and copies CSI sequences with `memcpy`. Height checks
run only when a newline advances the row. The allocation excludes skipped rows
and reserves reset sequences only for the requested height, with overflow checks.
For the bottom-25-rows case, the requested allocation falls from 1,140,001 to
2,851 bytes, calculated from the input length and reset counts. Each call still
uses one allocation. ANSI, UTF-8 and trailing-newline behavior are preserved.

## String matching macros

After building radare2, compare all four `R_STR_*_ANY` macros against loops and
literal OR chains:

```sh
make -B str_any STR_ANY_CFLAGS=-O2
LD_LIBRARY_PATH=../../libr/util DYLD_LIBRARY_PATH=../../libr/util ./str_any > str_any.csv
```

Repeat with `STR_ANY_CFLAGS=-O0` for an unoptimized build. Times are nanoseconds
per lookup; ratios above 1 mean the macro is slower. `./str_any 256` doubles the
default repetitions. Remove the executable with `make clean-str-any`.

The datasets are six sanitizer prefixes, four SHA names, and eighteen format
function names. Each runs with 0%, 50%, and 100% hits. Inputs are allocated at
runtime and shuffled deterministically. Misses alter the first or last character
of an entry. Prefix hits append text; suffix and substring hits extract part
of an entry. The latter two operations search for the key inside each entry.

Every result is checked before timing. Matchers cannot be inlined into the
timing loop; their helpers can still be inlined. Method order rotates over
five trials, and the best time is reported. Suffix baselines compute the key
length once per lookup. These are synthetic lookup timings, not measurements
of total application performance.

## Noreturn CFG chopping

`noreturn.py` compares installed build prefixes using fresh processes. It times
`aanr` after untimed `aa`, or `aaa` after startup. It disables user initialization
and shared plugins, selects each prefix's libraries explicitly, rotates build
order, discards one warmup per build and command, and records five trials.
`wall_s` measures the command, including pipe transport. `peak_rss_mib` is the
whole process's peak RSS, including startup, setup, the command, the `aflj`
summary and shutdown. The runner uses POSIX `wait4` and needs no Python packages.

Build each revision with identical options and preserve its executables and
libraries in a separate prefix before rebuilding. Symlinks to a shared checkout
must be replaced by copies. On macOS, verify loaded libraries with
`DYLD_PRINT_LIBRARIES=1`; on Linux, use `LD_DEBUG=libs`.

```sh
python3 test/bench/noreturn.py \
  --build master=/tmp/r2-master \
  --build original-pr=/tmp/r2-original-pr \
  --build optimized=/tmp/r2-optimized \
  --output noreturn-default.csv \
  test/bins/elf/dwarf_rust_bubble \
  test/bins/elf/pumasim \
  test/bins/mach0/rust/rust_nonnull_arm64
```

### Recorded comparison (2026-10-05)

The reference run used an Apple M1 Max, macOS 26.5.2, Apple clang 21.0.0,
`-O2` and Capstone 5. Master was `d5717f0658`; the original PR was
`cc76838309`, rebased onto that master as `c9c3bed4a8`. The optimized build
uses this PR's implementation. Each variant was built from the root with the
same configuration, then copied into a separate prefix. The master build used
`sys/install.sh --without-pull`; the other variants reused its configuration.
The loaded master libraries were checked with `DYLD_PRINT_LIBRARIES=1`.

Fixtures come from radare2-testbins commit
`e909ed6dbbf7a2e6563c23c7e126ad3cca0301c3`:

| Fixture | Bytes | SHA-256 |
| --- | ---: | --- |
| `elf/dwarf_rust_bubble` | 7,330,184 | `5916bc0cb2d4bced3169a2601804e86d19b8dc4f12178192c5937822dc25697b` |
| `elf/pumasim` | 9,508,376 | `446d5a77b7aa3cd2139b22492919ebfa2fbcb3205208e12c5a5ed2a3454b13c2` |
| `mach0/rust/rust_nonnull_arm64` | 444,408 | `a85c13d4340d144aeef114778dc520227bb16793ab46022cb349098ed049f320` |

## Assembler symbols and source splitting

Build radare2 from the root, then run:

```sh
make -C test/bench asm_code
test/bench/asm_code
```

The CSV reports microseconds. `equ` performs 4,096 substitutions with a fixed
referenced symbol and 0–8,192 unrelated symbols. Table construction and a
correctness check precede timing; the timed loop includes substitution and
freeing the result. Increasing unrelated symbols should not multiply lookup
cost. `lines` assembles 4,096–65,536 `.byte` directives and validates the emitted
bytes. Source generation is outside timing; assembly includes the normal
passes, tokenization, directives and output allocation, without a CPU backend.
These workloads isolate two generic libr/asm costs and need no ROM fixture.

Use identical compiler flags and repeat measurements when comparing versions.
For a real cartridge, separately time rasm2 with preprocessing, architecture
encoding and binary output enabled, and compare every result to the reference.
Remove the benchmark executable with `make -C test/bench clean-asm-code`.

## Analysis layouts and block storage

See [anal-layout.md](anal-layout.md) for the `anal-layout`, `anal-bb-storage`
and `anal-bb-lookup` benchmarks, their measurement boundaries, the pointer/pool/
inline matrix, and recorded result summaries.

## ESIL data-flow constant folding

After installing a local build, make the benchmark with
`make -C test/bench esil-dfg`. Compare identical builds by selecting each
installation's libraries for the same executable. For example, on Linux:

```sh
for mode in sum nested symbolic; do
    LD_LIBRARY_PATH="$before/lib" test/bench/esil-dfg 1000 "$mode"
    LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 "$mode"
done
```

The count is the number of updates to `eax`. Each update adds a constant
sum, a squared sum using `DUP`, or a symbolic sum that must not fold.
The CSV reports graph construction, folding alone, and construction through
register filtering in microseconds. Input generation, checking the entire
filtered expression and teardown are untimed. Repeat with increasing counts
and alternate library order. These are API timings, not whole-program
analysis. Remove the executable with `make -C test/bench clean-esil-dfg`.

For the one-shot register slice used by `aegf`, pass `filter`, the input ESIL
and the expected slice for `eax` (x86, 32 bits). This mode reports total
microseconds for the requested number of calls, including checking and
freeing each result. For example, compare an obfuscated addition and a
control where a bitwise operation depends on carries:

```sh
add='ebx,ecx,^,edx,=,ebx,ecx,&,esi,=,1,esi,<<,edx,+,eax,='
carry='ebx,1,+,ebx,&,eax,='
LD_LIBRARY_PATH="$before/lib" test/bench/esil-dfg 1000 filter "$add" "$add"
LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$add" 'ebx,ecx,+,eax,='
for dir in "$before" "$after"; do
    LD_LIBRARY_PATH="$dir/lib" test/bench/esil-dfg 1000 filter "$carry" "$carry"
done
```

### Mixed and nonlinear register slices

A useful cross-architecture control is the identity
`(x & y) * (x | y) + (x & ~y) * (y & ~x) == x * y`. Write
`m = x & y`: the four factors on the left are `m`, `x + y - m`,
`x - m` and `y - m`. Expansion cancels everything except `x * y`,
including at unsigned overflow. The RV64IM and x86-64 tests in `db/cmd/cmd_aeg`
also XOR the product with a third register and replay both versions.

For the 32-bit API benchmark above, compare a masked partition, a carry
crossing a Boolean operation, and a word product. Use the previous PR
revision (`f6b4e9575b`) as `before`; check the result on every call:

```sh
mask='ebx,0xff,&,ebx,0xffffff00,&,+,eax,='
nested='ebx,ecx,+,edx,^,ebx,ecx,+,edx,&,2,*,+,eax,='
prod='ebx,ecx,&,ebx,ecx,|,*,ebx,-1,^,ecx,&,ecx,-1,^,ebx,&,*,+,eax,='
for expr in "$mask" "$nested" "$prod"; do
    LD_LIBRARY_PATH="$before/lib" test/bench/esil-dfg 1000 filter "$expr" "$expr"
done
LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$mask" 'ebx,eax,='
LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$nested" 'ebx,ecx,+,edx,+,eax,='
LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$prod" 'ebx,ecx,*,eax,='
```

The packed path propagates weights backward and evaluates uniform Boolean
terms in parallel, one bit per input assignment. Subset inversion recovers
coefficients of bitwise intersections. This argument requires uniform
columns: for example, checking only zero and all ones cannot establish
that `x & (x + 1)` is zero. The sparse path instead treats a sum with
carries as one word when a bitwise operator inspects it. Its factors are
idempotent under bitwise AND, never under integer multiplication. Both
paths count repeated subexpressions and any final zero-extension mask
against the original live operation count.

For a corpus comparison, keep failed reductions and unchanged controls in
the denominator. Compare the same target, bytes and decoded ESIL on both
builds. Check target values independently; this filter is not a replacement
for the original instructions' flags, memory effects or fault behavior.

### Demanded bits and temporary elimination

Use `81eb8a4e7e` as the before build for these controls. The first two
predicates are zero: a square is 0 or 1 modulo 4, and four consecutive
integers include an even number and a different multiple of four. The
third expression is **not** constant (try `ebx = 2`). The final pair
distinguishes eliminating a temporary from duplicating a shared sum.

```sh
square='ebx,ebx,*,2,&,eax,='
four='ebx,ebx,1,+,*,ebx,2,+,*,ebx,3,+,*,7,&,eax,='
miss='ebx,ebx,*,4,&,eax,='
temp='ebx,ecx,&,edx,=,edx,edi,+,eax,='
shared='ebx,ecx,+,edx,=,edx,edx,*,eax,='
for expr in "$square" "$four" "$temp" "$miss" "$shared"; do
    LD_LIBRARY_PATH="$before/lib" test/bench/esil-dfg 1000 filter "$expr" "$expr"
done
for expr in "$square" "$four"; do
    LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$expr" '0x0,eax,='
done
LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$temp" 'ebx,ecx,&,edi,+,eax,='
for expr in "$miss" "$shared"; do
    LD_LIBRARY_PATH="$after/lib" test/bench/esil-dfg 1000 filter "$expr" "$expr"
done
```

The sparse path unions the bits needed by every consumer. For sums,
differences and products it includes the lower bits that could affect a
carry or borrow. At bit zero, multiplication is AND and addition and
subtraction are XOR. When at most six **individual input bits** matter,
a final constant check can enumerate all their assignments, including
mixed bit positions, within the remaining product budget. This is not
the six-**word** uniform-column test. Logical right shifts require a
full 64-bit slice; a low-word projection could discard an incoming bit.

Count arithmetic and bitwise operations separately from assignments.
Inlining may tie on tree operation count only when it eliminates a live
temporary. It does not establish a simpler arithmetic identity. To include
decoding, replay the AArch64 cases in `db/cmd/cmd_aeg` with `pieq` and
`aegf`; the API benchmark alone does not measure that cost.

### Guarded register slices

On AArch64, the false arm of a nonzero subtraction or XOR test implies
equality of the two operands. That equality is preserved by pure word
operations, even with full 64-bit support. A nonzero one-bit mask equals
that bit. An arbitrary nonzero mask does **not** equal the mask.

```sh
r2 -NNq -a arm -b 64 -c 'aegf x1,x2,-,?{,x1,x3,*,x0,=,}{,x2,x3,*,x0,=,} x0' -
r2 -NNq -a arm -b 64 -c '"aegf 1,x1,&,?{,1,x1,&,x0,=,}{,0,x0,=,} x0"' -
r2 -NNq -a arm -b 64 -c 'aegf x1,x2,-,?{,x1,0,^,x0,=,}{,x2,1,^,x0,=,} x0' -
```

The first two reduce to `x1,x3,*,x0,=` and `0x1,x1,&,x0,=`.
The third must retain both outcomes. The bounded replay covers at most
three unknown guard sites (eight assignments), sharing initial register
values, and compares results after the common suffix. For a complete
support of at most six bits it checks feasible path results exactly;
otherwise a bounded congruence proof can use guard equalities. This
does not model arbitrary control flow.

### Checking the one-shot fallback

The MBA front end distinguishes an executable conservative projection from
a declined or incomplete proof. For a fully parsed, straight-line nontrapping
division, it can ask the existing DFG for its slice; the DFG result is accepted
only when it matches the independently projected slice. Other opaque operations
may be projected without symbolic simplification. For malformed input, unknown
divisors, unsafe control transfer, or incomplete traces, the original input is
intentionally retained rather than running an uncertified DFG rewrite. The
ordinary DFG route remains available when the front end does not claim the
target (for example a non-GPR target). Low-word alias rewrites require an
explicit little-endian register profile.

For fixed scalar GPR targets, `aegf` can slice a trace when algebraic
normalization fails. Bit zero of the backwards stack mask is the top
slot. A register name becomes a dependency when consumed, not when
pushed; `NUM` snapshots its value. A partial write cannot kill a wider
read. Copying a low register into its parent on little-endian profiles
affects only the upper bits, unless the implicit flag state is live.
Every preceding store may feed a live load.

When a guard cannot be removed, the filter can trace both arms once.
Both start with an empty stack and must return either no value or one
value each. Each arm is sliced from the same outgoing demand; the union
of their incoming demands reaches the guard. A selected register name
remains a deferred read. A live flag computation retains its comparison
or strong assignment, including the old destination; a weak assignment
does not supply that state. See the x86 conditional move and AArch64
conditional set in `db/cmd/cmd_aeg` for both branch outcomes.

```sh
r2 -NNq -a x86 -b 64 -c 'aegf rbx,rcx,L*,rdx,=,rax,= rax' -
r2 -NNq -a x86 -b 64 -c 'aegf 7,rax,=,cl,?{,1,al,=,},9,rbx,= rax' -
r2 -NNq -a x86 -b 64 -c 'aegf 1,?{,-1,eax,=,},0,rbx,^=,eax,rax,= rax' -
```

Expect `rbx,rcx,L*,POP,rax,=`, `7,rax,=,cl,?{,1,al,=,}` and
`0xffffffff,rax,=`. Return the source unchanged for an incomplete
trace (including the 512-step limit), ambiguous flag dependencies or
an unresolved alternative that cannot be sliced. An empty slice is only
appropriate when the target is unaffected. This contract concerns the
requested register on normal ESIL completion, not machine translation,
faults or other side effects. It does not extend to the separate raw
graph API or vector register banks.
