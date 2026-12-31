# radare2 review guide

These rules draw on [PR reviews](prompt.txt) and maintainer follow-ups.
Use [AGENTS.md](../../AGENTS.md) for the editing and build workflow,
[DEVELOPERS.md](../../DEVELOPERS.md) and the [style example](../indent-example.c)
for conventions, and [DONT.md](DONT.md) for review pitfalls.

## Scope and design

- Trace the reported behavior through its normal entry point and callers.
  Fix it at the layer that owns it. Reuse an existing helper or API, extract
  a private helper for shared logic or a long command `case`, and keep
  unrelated edits out of the patch. Prefer a smaller implementation when it
  preserves behavior and readability.
- Before adding a formatting helper, check whether you can reuse an existing
  formatter and post-process just the text it appends.
- Keep helpers `static` in a file or `R_IPI` within a library. For a small
  helper shared across libraries, consider `static inline` in a private
  header that the build does not install. Use accessors, plugin wrappers,
  and bindings to preserve library boundaries.
- Add `R_API` only for a concrete public use case. Before changing exports
  or public layouts, check both external consumers and in-tree callers.
  Follow the [ABI policy](../abi.md).
- Pass only what a helper needs. If the caller has parsed the output mode,
  pass that mode directly. Group related arguments in a struct when it
  simplifies calls or clarifies shared state and ownership.
- Keep session state in its owning instance. Preserve thread-local storage
  and balance lock pairs. Restore temporary config, console mode, or seek
  changes on success, error, and cancellation.
- Pass the address, byte pointer, and available length to helpers. Reuse
  the caller's bounded buffer and decoded instruction while valid. If more
  bytes are needed, read them at the explicit address without changing the
  seek or copying the whole block.

## Style and naming

- Match the [house style](../../AGENTS.md#style). In particular, keep
  declarations and definitions on one line (`static void foo(int x)`) and
  space calls and control syntax (`foo (x)`, `if (x) {`). Use `(void)`
  for empty parameter lists.
- Use guard clauses, omit `else` after an unconditional exit, and keep
  side effects in separate statements. Parenthesize macro parameters where
  they are expanded.
- Name public functions `r_<module>_<object>_<action>`, with `new` and
  `free` for ownership. Give private helpers short, descriptive names
  such as `append_cmdf` and omit the `r_` prefix. Use names such as
  `RAnalFunction` for types and `r_anal_function_t` for struct tags.

## Ownership and errors

- Use `R_OWNED`, `R_UNOWNED`, and `R_TRANSIENT` according to
  [the ownership guide](../borrow.md). Document how to release owned results,
  what ends a borrow, and who owns a conditional transfer on failure.
- When growing a buffer, compute the new size once in a local, `realloc` into
  a temporary, and update the pointer and size fields only after success.
- Validate signed sizes before conversion. Release owned resources on every
  exit. Call NULL-safe destructors directly, use `R_FREE` when the cleared
  pointer will be read later, and drain builders when transferring their
  output.
- Let the registry own attachment and removal, including its reference.
  Complete updates before callbacks when their contract permits. If a
  callback can end a borrow, hold a reference when you need the object
  afterward. Recheck membership when the next operation requires it.
- Use [RFreeze](../../libr/include/r_util/r_freeze.h) for same-thread
  traversal across mutation. Release each view and detach before mutating
  or freeing a backing vector. Handle failed snapshots, including a view
  becoming empty on detach. Raw views need a separate lifetime guarantee.
- Use `R_RETURN_*` for public preconditions. Use ordinary checks for
  malformed input, short reads, and allocation failures. Propagate failure
  using the API's error value, `r_core_return_code` where applicable, or a
  nonzero CLI exit status.
- Do not check the result of `strdup` or of a `malloc` with a small constant
  size. Such an allocation only fails when the process is already out of
  address space or the heap is corrupt, so the check adds a branch that
  cannot be acted on. This covers `strdup` of literals, bounded config
  values, and names of bounded length, and it covers fixed `malloc` sizes
  that do not depend on the input. A caller that needs to survive a failed
  copy must bound the input instead, as described below.
- Check allocation results when the size comes from the input, such as a
  string read from a file, a length field, or an unbounded user argument.
  Cap such sizes where the format allows it, so the copy stays small and
  its result does not need a separate NULL branch.
- Check file-derived counts and lengths before allocating, reading, or
  looping. Input-sized allocations are the exception to the small-copy rule
  above, so check their results. Use overflow helpers for sizes and
  `off > len || size > len - off` for unsigned range checks. Require the
  expected byte count on fixed-size reads, bound recursion, and ensure the
  loop advances. Preserve validated partial results when the format allows it.
- Prefer direct APIs for untrusted input. When generating r2 commands, use
  the escaping or name-filtering contract for that command. Keep user
  strings out of shell command construction.

## Performance

- Keep repeat scans, lookups, allocations, and copies out of hot loops.
  Reuse buffers where ownership permits, read in blocks, and keep cached
  values within their validity scope. Move invariant work outside loops.
  Defer copies, counts, and builder allocation until the selected mode
  needs them. Skip optional work when there is nothing to process.
- Report before-and-after timings for performance changes using the same
  build settings, commands, and representative inputs.
- Poll for cancellation in long-running work. Use
  [RBreakBind](../../libr/include/r_bind.h) in libraries and
  `r_cons_break_bind` in console callers. Balance successful begins with
  ends and console break pushes with pops on every exit.

## Commands and output

- Add `?` help for new commands and modifiers using `RCoreHelpMessage`
  and `r_core_cmd_help_match`. Put `[?]` first, bracket optional
  arguments, and keep help under 80 columns.
- Keep `j` output valid JSON using PJ and `*` output valid r2 commands.
  Libraries return data or build output. Print via `r_cons_*` or RTable,
  align with spaces, and honor `scr.utf8` and `scr.color`.
- Separate traversal, formatting, and console output. Share the iterator
  across modes that visit the same items in the same order. Reuse the
  item formatter for a single result and a list.
- Batch bounded lists into an RStrBuf or PJ. Write a nonempty buffer
  once with `r_cons_write` and its known byte length. Preserve streaming
  when output is large or interactive.
- Keep trusted formatting separate from untrusted data when filtering output.
  Avoid parsing format strings to distinguish intentional delimiters from
  input characters.
- Centralize script serialization. For one raw r2 command per line,
  [`append_cmdf`](../../libr/util/cmd_priv.h) adds the leading quote,
  replaces embedded line breaks with spaces, and appends a newline.
  Apply command-specific escaping to arguments before formatting.
- Use `R_LOG_*` for concise diagnostics, with `R_LOG_ORIGIN` before
  includes in plugins and formats. Use ERROR for a failed operation, WARN
  for recoverable problems worth showing, and DEBUG for details. Omit the
  level prefix and trailing newline or period.
- Use `r_num_math` for command expressions. When parse failures matter,
  use `r_num_math_err` and check its error output. Use the config API,
  including its boolean accessors, and keep path settings under `dir.*`.
- Respect `scr.interactive`. Test prompt changes with a terminal and with
  piped input or redirected output. For prompts that can install or remove
  something at startup, require Enter before acting on a typed choice.

## Plugins

- Keep arch decoders on the supplied `op->bytes` and CPU settings in
  `RArchConfig`. Check available bytes before decoding and report size
  and analysis metadata even without `R_ARCH_OP_MASK_DISASM`. Share
  opcode tables when encoder and decoder can use the same description.
- Verify control flow against the ISA or a reference emulator. Check
  operand roles, displacement sign and scaling, PC base, address width,
  and delay slots. Leave unresolved jump targets unset. Verify how
  analysis consumes `op->fail` for that op type before changing it, and
  use the actual fall-through address when reporting that edge.
- Keep bin plugins focused on parsing. Leave patching to I/O and heavy scans
  to analysis. Use suffixes such as `bpf.cs` for alternative plugins.
  Check Make and Meson registration, plugin-list tests, and author and
  license metadata. Keep GPL plugins out of no-GPL builds.

## Tests

- Use `test/db/asm/` for encoding and decoding, the relevant r2r suite for
  plugin or command behavior, and `test/unit/` for direct library API
  contracts. Follow the [test formats](../../test/README.md#test-types).
- Prefer `ad` when assembly and disassembly round-trip exactly. Use `a`
  or `d` for one-direction cases and `!a` or `!d` for rejected input.
  Cover operand forms and boundaries.
- Reproduce the reported failure on the baseline and verify the rebuild
  when practical. For CI-only failures, match the relevant OS, endianness,
  or backend before updating expectations. Exercise alternate providers
  and missing or empty results when changing a dispatch or fallback path.
- For output refactors, compare deterministic results byte for byte
  before and after the change. Cover affected text, JSON, and script
  modes, empty and multiple results, single-item queries, and `~` filters.
  Check that exported scripts replay as intended.
- For control-flow fixes, use explicit instructions on each tested path.
  Check blocks and termination with `af` and `afb`, call xrefs for target
  changes, and resulting PC, registers, or memory for ESIL fixes.
- Reuse fixtures and group compatible cases, with `?e` to separate
  output. Keep `ARGS` limited to non-default settings. For leak coverage,
  extend a compatible `test/db/leak/` case first. Each `RUN` starts a
  fresh r2 under Valgrind. Use `e log.level=0` and finish with `?e ok`.
- Verify which executable, libraries, and plugins were tested. See
  [Regression testing](../../DEVELOPERS.md#regression-testing) for
  `symstall` and uninstalled builds. If a known failure must stay in
  the suite, use `BROKEN=1` for command tests or `B` for assembly tests.

## Build and review

- Follow [the build rules](../../AGENTS.md#build) for Make, Meson, and
  generated files. Use POSIX shell and move complex shell logic to scripts.
  Use `$(VAR)` for Make variables and `$(SHELL)` to run scripts.
- When changing symbol visibility, compare the affected libraries'
  exports before and after rebuilding. On ELF systems, use
  `nm -D --defined-only` to check which symbols are public.
- Check review findings against current behavior before changing code.
  Keep a PR focused. When committing, split independent fixes, preserve
  authors and co-authors when squashing, and use the
  [commit tags](../../DEVELOPERS.md#commit-messages). Send vendored fixes
  upstream first.

## Encodings, sizes and limits

- Track bytes, code units, and code points separately. NTFS stores names
  and labels as UTF-16LE; an on-disk length byte counts `sizeof (ut16)`
  units, and 255 units can expand to 1020 UTF-8 bytes. Size buffers from
  the unit count and the 4-byte UTF-8 worst case.
- Replace magic numeric ranges with named helpers or constants as soon
  as they appear in validation and decoding. Keep raw hex values in one
  place.
- When a helper starts returning owned results or an `RStrBuf` drain,
  audit every caller. An empty result can become an empty hash key and
  merge unrelated entries; check with `R_STR_ISEMPTY`/`R_STR_ISNOTEMPTY`
  at the consumer. Check `r_strbuf_new` results with `R_RETURN_VAL_IF_FAIL`
  and check `r_strbuf_append*` results before draining.
- Validate file-derived lengths once at parse, not per consumer. Reject
  an odd UTF-16 byte length where the length is read, so the decode call
  can pass a named `units` count instead of `len / 2` at the call site.
- Use the spec value for a spec limit such as 255 rather than an
  unrelated type macro (`UT8_MAX`), and comment the unit.
