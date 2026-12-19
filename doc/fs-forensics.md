# Inspecting deleted files and retained records

Use `mdx /root` for a short list of deleted entries. Use `mdxv /root` to
see what survived and how the filesystem identified each entry. Append
`j` for a JSON array, or run `mdxv?` for help.

| Command | Scope |
| --- | --- |
| `mdxv /root/Docs` | Evidence associated with this directory |
| `mdxvj /root 958` | Entries under a directory ID, or streams under a file ID on filesystems with forks |
| `mdxvj /root 0` | Volume scan where supported, including records that have lost their parent |
| `mdxvj /root/live` | Retained versions when the path resolves through the version provider |
| `mdxr /root` | Recursive deleted paths through the directory hierarchy |

A volume scan can read the entire image. Directory and volume results
can describe the same file with different evidence. For example, ext
directory slack can preserve a name while an inode scan finds only
`inode-13`. Compare the record number and generation before joining them.

## Reading a result

* `deleted` means the filesystem has evidence of deletion. `orphan` identifies
  an allocated record outside the live tree. `retained` covers older versions
  or copies that may still have a live counterpart. `unknown` means the
  available metadata cannot establish the state.
* `source` describes where the evidence came from. `record` identifies the
  source record in filesystem-specific units. `object` and `parent` identify
  the original object and parent when known.
* `metadata` and `physical` are byte addresses in the mounted image's I/O
  address space. The former locates metadata, the latter the first indicated
  payload byte. `logical` is a byte offset in the original file.
* `size` can describe a single surviving fragment. `capacity` gives an upper
  bound when the original end of file is unknown. `available` reports bytes
  accounted for by the indicated chain or fragment. Missing fields are
  unknown. A zero value is meaningful.
* `carved`, `heuristic`, `partial`, `conflict`, `name_lost` and `size_unknown`
  qualify the result. A valid metadata checksum alone cannot establish
  that the payload survived. A conflict can indicate reuse by a live file.
* `id` selects an entry on this mount. `ref` selects a specific version
  on the original mount while the backing image stays unchanged. Treat
  both as opaque and preserve all 64 bits. A row without either can still
  identify useful bytes. A record number alone is insufficient for recovery.

## From evidence to bytes

Open `test/bins/fs/amiga/ofs.adf` in r2. With the image mounted at `/root`,
inspect the deleted file called `Lost` and its data blocks.

```
mdxv /root/Docs
mdxvj /root 0
miej /root 961 salvage
mgxj /root 961 salvage 0
mfoj /root 0x78418
```

Check the returned ranges and status before exporting.
Use `mgx /root 961 - salvage` to print the recovered data.
For a file version, use its `ref` with
`mij`, `miej` or `mgv`. The following example uses
`gzip://test/bins/fs/ext-journal/ext4-versions.img.gz`.

```
mdxvj /root/live
mij `mdxvj /root/live~{[0].ref}`
```

## Filesystem support

| Filesystem | Evidence and limits |
| --- | --- |
| Amiga OFS and FFS | Headers, orphaned records, cache remnants, OFS data chains and FFS extension lists. An FFS list has no reliable original logical offset or EOF. Damaged headers and unverified allocation have no recovery ID. |
| FAT12, FAT16 and FAT32 | Directory offsets, long-name candidates, first clusters, chain lengths and live ownership conflicts. The default scan follows surviving links without guessing contiguous allocation. |
| ext2, ext3 and ext4 | Directory slack by path, free inodes by volume, deletion times and generations. File history can include journal transactions. |
| NTFS | MFT record location, record and parent sequence numbers, named stream counts and stream IDs. A stale parent reference can appear only in the volume view. |
| HFS and HFS+ | Catalog and thread records, CNIDs, resource forks, attributes and HFS+ journal transactions. A thread can preserve a name after its file record is gone. |
| Btrfs | File history from snapshots and backup roots. Use the version reference to select the correct subvolume. |
| APFS | Older checksum-valid volume superblocks and directory records from retained catalog roots that are themselves leaves. Metadata only. |
| BFS | Log copies and structurally valid deleted inodes, with conflicts for live objects. Metadata only. |
| UBIFS | Unindexed, CRC-checked directory entries, inode records and data fragments. Uncompressed fragments can include their byte address. No recovery ID. |

On Amiga, `mdxv /root 0` includes the evidence available from `m:carve`.
The plugin commands remain useful for focused work. `m:timeline` orders
retained timestamps, `m:slack` shows unused metadata bytes, and `m:cache`
inspects directory cache records. Use `mfuj /root slack` for unused bytes
at the ends of allocated file blocks where supported.
