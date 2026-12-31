# radare2 review pitfalls

See [MUST.md](MUST.md) for the review guide.

## APIs and helpers

- Avoid speculative API variants. If every caller appends to an RStrBuf,
  defer variants that return an owned string or accept a `va_list` until
  a caller needs them.
- Keep command syntax out of generic string and buffer APIs. Put shared
  formatting rules in the code that owns the output format.
- Avoid chains of wrappers that only forward arguments or split one
  cleanup operation across several functions. Keep the owner of each
  resource and the path for reporting errors easy to follow.
- Avoid converting NULL to an empty string when the absence of a value
  lets you skip the operation entirely.

## C and portability

- Avoid casts that hide incompatible types or callback signatures. A cast
  from `size_t *` to `int *` leaves the original storage unchanged.
  Match the signature or use a correctly typed adapter.
- Use the actual destination capacity for bounded copies. `sizeof (dst)`
  gives the array size only while `dst` is an array. A fixed field copied
  with `r_str_ncpy` needs nonzero capacity for the terminator. Use
  `r_str_newf` or RStrBuf for arbitrary formatted output.
- Use the umbrella header when it declares what you need, and keep
  OS-specific guards for OS-specific features. Pass an opened handle to
  `r_lib_dl_sym`.

| Pitfall | Preferred API |
| --- | --- |
| Hand-counted prefixes or substring checks for exact tokens | `r_str_startswith`, `r_str_endswith`, or `!strcmp` for exact matches |
| Nonportable string functions or tokenization | `r_str_ndup`, `r_str_casecmp`, `r_str_rchr`, or the `r_str_split_*` and `r_str_argv` APIs |
| Unbounded scanf strings or printf macros in scan formats | `r_str_scanf` with bounded fields such as `%.s` |
| Manual path joins or temp-file creation | `r_file_new`, `r_file_tmpfile` |
| Reading raw bytes through struct casts | Checked buffer reads or endian helpers after a bounds check |
| Numeric database keys formatted as strings or transient pointer keys | Numeric Sdb or hash-table APIs with stable IDs or addresses |

## Lifetime and input

- Do not add `if (!p)` guards around `strdup` or a small fixed-size `malloc`.
  A short copy fails only under heap exhaustion or corruption, which these
  guards do not recover from, and they contradict the small-allocation
  convention in [MUST.md](MUST.md). Bound the input instead, and check the
  result only when the requested size is input-derived. See
  [Pointer ownership and lifetime](../borrow.md).
- Treat `core->block` and `core->blocksize` as tainted globals within each
  `RCore`. Callbacks, iterators, and other threads can resize, replace, or
  overwrite the block. Never cache its pointer or length across callbacks,
  iterations, or threads. Never use a temporary seek to supply helper input.
- Keep blanket `strdup` calls out of dispatchers and forwarding wrappers.
  `r_core_cmd` and `r_cmd_call_context` borrow their input for the call.
  Copy at the call site that passes core-owned storage, such as a config
  value, an undo action, or `cmd.log`, when nested execution can free or
  replace it. For example, `cmd_alias` builds an owned command before
  executing an alias that could redefine or delete itself. See
  [Pointer ownership and lifetime](../borrow.md).
- A reference keeps the object alive. Registration, parent lifetime, and
  borrowed fields have separate contracts. Call
  `r_anal_function_is_registered` with a valid function pointer. A frozen
  view preserves the pointer sequence while elements can still change or
  leave the collection.
- Avoid caches of mutable data without an invalidation strategy, and avoid
  mutable globals or function-local statics shared across sessions.
- Check search results before dereferencing and lengths before indexing.
  Compare values directly in comparators to avoid overflow from subtraction.
  Keep runtime checks active in release builds, where `R_RETURN_*` can
  compile out.
- Do not change a size field before `realloc` and roll it back on failure.
- Assign the result of `r_str_replace` because it can reallocate. Use
  `sdb_const_get` for borrows and avoid `sdb_fmt` in thread-safe code.

## Behavior and tests

- Avoid constructing and parsing a nested command for each item when a
  direct API or shared formatter can produce the same result.
- Avoid capturing console output just to copy it into a second buffer
  and print it again. Let text formatters write directly when possible.
  If JSON needs to embed the captured text, balance `r_cons_push` and
  `r_cons_pop` on every exit.
- A register-held destination, a pointer slot, or a branch condition alone
  gives no concrete jump target. Preserve ESIL semantics callers rely on.
- Avoid changing the working directory or core seek as a hidden helper
  side effect. Bin plugins should leave input and user configuration intact.
- Check the reason for every changed `EXPECT`. Update it for an intended
  behavior change and fix the code when a change is unexpected.
- Use `pa` and `pad` for command behavior, and the assembly suite for
  instruction round trips. An isolated `wx` and `ao` test misses graph
  traversal, xrefs, and execution. Zero-filled padding can mask a missing
  target or terminator. See [Tests](MUST.md#tests).
- Keep r2r tests independent of external shell tools and shared scratch
  paths. Prefer internal filters such as `~` and in-memory fixtures.

## Patch hygiene

- Avoid chasing a smaller line count at the expense of clarity. Review
  the diff for redundant helpers, dependencies, allocations, repeated
  traversals, and lost error checks.
- Keep reformatting out of behavior changes. Run `clang-format-radare2`
  only when requested. Remove stray debug prints and temporary files.
- Preserve licenses and intentional protocol URLs, especially in fixtures.
  Apply or discuss review suggestions before resolving them.
