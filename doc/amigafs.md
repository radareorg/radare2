These are **filesystem-specific forensic commands** for the Amiga OFS and FFS plugins. The `m:` prefix dispatches commands to the filesystem selected by `fs.cwd`.

### `m:carve` — Find lost files

Scans disk blocks independently of the directory tree, looking for:

- Deleted file headers.
- Allocated files disconnected from directories.
- OFS data chains whose original headers were erased.
- Surviving FFS extension blocks.
- File metadata on disks with damaged allocation bitmaps.

Results provide IDs that can be used with `mgx` for recovery when allocation evidence permits.

### `m:timeline` — Reconstruct filesystem activity

Lists surviving filesystem records chronologically, including live, deleted, orphaned and cached entries.

It exposes modification timestamps, filenames, sizes, ownership, protection flags and comments.

It cannot determine the exact deletion time.

### `m:slack` — Find residual metadata

Examines unused space inside filesystem metadata blocks for leftover bytes, including:

- Previous filenames and comments.
- Stale data-block pointers.
- Old symbolic link contents.
- Unused directory-cache space.

This complements `mfuj /root slack`, which reports unused space at the end of allocated file data blocks.

### `m:cache` — Recover directory-cache records

On DOS4 and DOS5 volumes, scans directory caches for surviving filenames, sizes, timestamps and other metadata, even when the original file header is gone.

### `m:boot` — Inspect boot blocks

Reports boot code, checksum validity, root-block discrepancies, volume label and filesystem creation and modification dates.

### Example session

```sh
r2 test/bins/fs/amiga/ofs.adf
```

```text
e fs.cwd=/root
m:?
m:boot
m:carve
m:timeline
m:slack
mdxr /root
miej /root 961 salvage
mgx /root 961 recovered.bin
```

All five commands support JSON output by appending `j`, such as `m:carvej`.

**The distinction between `mdx` and `m:carve`** is that `mdx` presents recoverable deleted entries through the standard filesystem interface, while `m:carve` also exposes lower-level evidence, including orphaned and uncertain records.
