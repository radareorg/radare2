# RAID metadata and member images

## Find a Linux MD superblock

Open the disk image read-only and use physical byte offsets.

```sh
r2 -n -e io.va=false disk.img
```

```text
> mp md
0 fd 0x0000032000 0x0000032104
> px 0x104 @ 0x32000
```

The columns are the entry number, type, start, and exclusive end. The row
describes a **synthetic partition** of type `fd` covering the validated metadata.
In this example it occupies 260 bytes at image offset `0x32000`. The command
reads the image and leaves the partition table untouched.

`mp md` probes the whole image and each usable partition range. A member can
occupy an entire disk or a partition. GPT probing checks the primary header
for 512-byte and 4096-byte logical sectors. MBR and EBR probing uses 512-byte
sectors. To probe a single partition starting at `0x10000`, run
`mp md 0x10000`. If that offset has no matching partition-table entry, the
probe uses the range from that offset to the end of the image. A separately
opened member image or readable block device such as `/dev/sda1` starts at
offset zero. See `mp?` for command help. [MD probe](../libr/fs/p/part_md.c)

An empty result means the probe found no validated native MD superblock in
those ranges. For example, an image captured from an assembled `/dev/md0`
contains the logical array data. A partial member capture may omit a
superblock near the end. [Linux MD documentation][linux-md]

## Linux MD on disk

Let `start` and `length` be the member's byte range. Add `start` to the offsets
below to get an absolute image offset. Tail placement uses the member's
exact length, including when another partition follows it. The four locations
are fixed by the format, so discovery needs no full-image signature scan.
[Linux MD on-disk definitions][md-p], [mdadm 1.x placement][mdadm-placement]

| Metadata | Byte offset within the member |
| --- | ---: |
| 1.2 | `0x1000` |
| 1.1 | `0` |
| 1.0 | `align_down(length, 4096) - 8192` |
| 0.90 | `align_down(length, 65536) - 65536` |

Version 1.x uses little-endian fields. Its superblock starts with the magic
`fc 4e 2b a9` and the major version `01 00 00 00`. The minor version is
inferred from placement. The legacy format uses the writing host's byte
order. It can therefore also start with `a9 2b 4e fc`. The probe checks the
magic, version, checksum, and basic geometry. For 1.x, it also checks the
recorded superblock offset and bounds the role table. The reported length
is 4096 bytes for legacy MD and `256 + 2 * max_dev` for 1.x. [Linux MD
on-disk definitions][md-p], [Linux MD validation][md-validation]

Useful offsets within a 1.x superblock are listed below. Sizes and offsets
stored in sectors use units of 512 bytes. For example, member payload begins
at `start + data_offset * 512`. The payload and the superblock have separate
byte ranges. [Linux MD on-disk definitions][md-p]

| Offset | Fields |
| --- | --- |
| `0x10`, `0x20` | Array UUID and name |
| `0x48`–`0x5c` | RAID level, layout, component size, chunk size, and member count |
| `0x80`, `0x88`, `0x90` | Data offset, data size, and superblock offset |
| `0xa0`, `0xa8` | Device number and member UUID |
| `0xc8`, `0xd8`, `0xdc` | Event counter, checksum, and role-table entry count |
| `0x100` | Role table, indexed by device number |

## Pending work in radare2

- Add structured inspection output for the metadata version, array
  identity, member role, data range, and recovery state. The current
  `r_fs_partitions(fs, "md", offset)` API returns `RFSPartition` ranges.
  The probe reads an `RBuffer` backed by the existing I/O binding. Other
  formats can use the same bounded byte reads and keep their own decoders.
  [Partition API](../libr/include/r_fs.h), [MD probe](../libr/fs/p/part_md.c)
- Add decoders and image fixtures for NetBSD RAIDframe, FreeBSD GEOM, and
  OpenBSD softraid. Include both member images and disks where member ranges
  come from partition tables or disklabels. Cover short reads, corrupt
  labels, and different sector sizes where the format allows them.
- Add read-only array assembly. Group members by array identity and check
  geometry, roles, and freshness before exposing a logical disk to the
  filesystem plugins. Start with a verified, in-sync RAID1 mirror and
  equal-size RAID0. RAID10 and parity layouts require their own mapping and
  recovery logic. Dirty, degraded parity arrays need explicit handling
  because stale parity can produce incorrect data. [Linux MD
  documentation][linux-md], [Linux RAID0 layout code][linux-raid0]

## BSD formats

### NetBSD RAIDframe

`raidctl` manages RAIDframe arrays. NetBSD normally uses partitions tagged
`FS_RAID` in the disklabel or with the NetBSD RAID GPT type. The component
label starts at member offset **16 KiB**. The kernel reads a 1 KiB label area,
or one sector if that is larger. The label records the array serial number,
member row and column, modification counter, geometry, and clean state. The
reserved prefix is 64 sectors. A decoder should validate the version,
coordinates, geometry, and byte order. The kernel recognizes byte-swapped
version 2 labels. [NetBSD raid(4)][netbsd-raid], [NetBSD GPT
types][netbsd-gpt], [RAIDframe label reader][netbsd-label], [RAIDframe
label structure][netbsd-fields]

### FreeBSD GEOM

Native `gmirror` and automatic `gstripe` use the **last logical sector**
of each GEOM provider, so look at `length - sector_size` relative to the
member. The provider can be a disk or a partition. `gmirror` identifies
itself with `GEOM::MIRROR` and validates a version-specific MD5 digest.
`gstripe` uses `GEOM::STRIPE` and records the set ID, member index and count,
and stripe size. FreeBSD's separate `graid` class handles several firmware
and controller formats, including SNIA DDF and Intel RAID metadata.
[GEOM mirror reader][geom-mirror], [GEOM mirror layout][geom-mirror-layout],
[GEOM stripe reader][geom-stripe], [GEOM stripe layout][geom-stripe-layout],
[FreeBSD graid(8)][geom-raid]

### OpenBSD softraid

`bioctl` manages `softraid` volumes. A member, called a chunk, normally uses
a disklabel partition of type `RAID`. Native metadata starts at member offset
**8 KiB**, with a 32 KiB reserved metadata area. The header records the volume
UUID, RAID level, chunk count and ID, and data block number. The kernel checks
an MD5 digest over the invariant header fields and handles version-specific
fields when reading older layouts. The same format family covers RAID0,
RAID1, RAID5, concatenation, and the CRYPTO and RAID1C disciplines. Encryption
would be a separate step after identifying the chunk. [OpenBSD
softraid(4)][openbsd-raid], [OpenBSD metadata layout][openbsd-layout],
[OpenBSD validation and version handling][openbsd-validation]

## Other formats to consider

- **Firmware and controller RAID.** SNIA DDF is a published disk data format.
  Intel IMSM has its own layout. Both can occur on disks used by Linux
  `mdadm` and FreeBSD `graid`. Use the metadata format as the decoder
  identity so the same decoder can serve images from either OS.
  [SNIA DDF specification][snia-ddf], [mdadm DDF decoder][mdadm-ddf],
  [mdadm IMSM decoder][mdadm-imsm], [FreeBSD graid(8)][geom-raid]
- **macOS.** AppleRAID uses its own member headers for mirrors, stripes, and
  concatenated sets. Apple's published reader checks a tail-relative
  version 2 header and can fall back to a version 1 header at byte zero.
  [AppleRAID source][apple-raid], [AppleRAID header reader][apple-member]
- **Windows.** Legacy Dynamic Disks use the Logical Disk Manager (LDM)
  database for mirrored, striped, spanned, and RAID5 volumes. Storage Spaces
  uses a separate storage-pool format with simple, mirror, and parity
  layouts. Each needs its own metadata decoder. [Microsoft LDM
  documentation][windows-ldm], [Microsoft Storage Spaces][windows-spaces]
- **Filesystem-managed redundancy.** ZFS on illumos and OpenZFS on FreeBSD
  and Linux use ZFS vdev labels for configurations such as mirrors and
  RAIDZ, with two labels at each end of a leaf member. Btrfs on Linux uses
  RAID profiles for its data and metadata block groups. Both filesystems
  need their own mapping logic to expose files. [OpenZFS vdevs][zfs-vdevs],
  [OpenZFS label layout][zfs-labels], [illumos label layout][illumos-labels],
  [Btrfs profiles][btrfs-profiles]

[linux-md]: https://www.kernel.org/doc/html/latest/admin-guide/md.html
[md-p]: https://github.com/torvalds/linux/blob/master/include/uapi/linux/raid/md_p.h
[mdadm-placement]: https://github.com/md-raid-utilities/mdadm/blob/main/super1.c#L2059-L2090
[md-validation]: https://github.com/torvalds/linux/blob/master/drivers/md/md.c
[linux-raid0]: https://github.com/torvalds/linux/blob/master/drivers/md/raid0.c
[netbsd-raid]: https://man.netbsd.org/raid.4
[netbsd-gpt]: https://man.netbsd.org/gpt.8
[netbsd-label]: https://github.com/NetBSD/src/blob/trunk/sys/dev/raidframe/rf_netbsdkintf.c#L2250-L2397
[netbsd-fields]: https://github.com/NetBSD/src/blob/trunk/sys/dev/raidframe/raidframevar.h
[geom-mirror]: https://github.com/freebsd/freebsd-src/blob/main/sys/geom/mirror/g_mirror.c#L2769-L2809
[geom-mirror-layout]: https://github.com/freebsd/freebsd-src/blob/main/sys/geom/mirror/g_mirror.h
[geom-stripe]: https://github.com/freebsd/freebsd-src/blob/main/sys/geom/stripe/g_stripe.c#L677-L701
[geom-stripe-layout]: https://github.com/freebsd/freebsd-src/blob/main/sys/geom/stripe/g_stripe.h
[geom-raid]: https://man.freebsd.org/cgi/man.cgi?query=graid&sektion=8
[openbsd-raid]: https://man.openbsd.org/softraid.4
[openbsd-layout]: https://github.com/openbsd/src/blob/master/sys/dev/softraidvar.h
[openbsd-validation]: https://github.com/openbsd/src/blob/master/sys/dev/softraid.c#L871-L922
[snia-ddf]: https://www.snia.org/tech_activities/standards/curr_standards/ddf
[mdadm-ddf]: https://github.com/md-raid-utilities/mdadm/blob/main/super-ddf.c
[mdadm-imsm]: https://github.com/md-raid-utilities/mdadm/blob/main/super-intel.c
[apple-raid]: https://github.com/apple-oss-distributions/AppleRAID
[apple-member]: https://github.com/apple-oss-distributions/AppleRAID/blob/main/AppleRAIDMember.cpp
[windows-ldm]: https://learn.microsoft.com/en-us/sysinternals/downloads/ldmdump
[windows-spaces]: https://learn.microsoft.com/en-us/windows-server/storage/storage-spaces/overview
[zfs-vdevs]: https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Pool%20Structure/VDEVs.html
[zfs-labels]: https://github.com/openzfs/zfs/blob/master/include/sys/vdev_impl.h
[illumos-labels]: https://github.com/illumos/illumos-gate/blob/master/usr/src/uts/common/fs/zfs/sys/vdev_impl.h
[btrfs-profiles]: https://btrfs.readthedocs.io/en/latest/mkfs.btrfs.html
