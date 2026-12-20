# radare2 review pitfalls

See [MUST.md](MUST.md) for the review guide.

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
- Assign the result of `r_str_replace` because it can reallocate. Use
  `sdb_const_get` for borrows and avoid `sdb_fmt` in thread-safe code.

## Behavior and tests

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

- Keep reformatting out of behavior changes. Run `clang-format-radare2`
  only when requested. Remove stray debug prints and temporary files.
- Preserve licenses and intentional protocol URLs, especially in fixtures.
  Apply or discuss review suggestions before resolving them.
