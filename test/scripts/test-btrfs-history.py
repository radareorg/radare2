#!/usr/bin/env python3

import ctypes as C
import ctypes.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib


ROOT = Path(__file__).resolve().parents[2]
R2 = os.environ.get("R2", str(ROOT / "binr/radare2/radare2"))
BLOCK = 4096
NODE = 16384
HEADER = 101
SUPER = (65536, 64 << 20)
BACKUPS = 2859
CSUM_OBJECTID = (1 << 64) - 10


def crc(data, seed=0xffffffff):
    for byte in data:
        seed ^= byte
        for _ in range(8):
            seed = (seed >> 1) ^ (0x82f63b78 if seed & 1 else 0)
    return seed


def checksum(data):
    return crc(data) ^ 0xffffffff


def seal(data):
    struct.pack_into("<I", data, 0, checksum(data[32:]))
    return data


class Image:
    def __init__(self, fp):
        self.fp = fp
        self.super = self.read(SUPER[0])
        self.chunk_root, = struct.unpack_from("<Q", self.super, 88)
        system_len, = struct.unpack_from("<I", self.super, 160)
        self.chunks = self.parse_chunks(self.super, 811, 811 + system_len)
        _, chunk_items = self.leaf(self.chunk_root)
        for key, data in chunk_items.items():
            if key[1] == 228:
                self.add_chunk(self.chunks, key[2], data)

    def read(self, physical, size=BLOCK):
        self.fp.seek(physical)
        return bytearray(self.fp.read(size))

    def write(self, physical, data):
        self.fp.seek(physical)
        self.fp.write(data)
        self.fp.flush()

    @staticmethod
    def add_chunk(chunks, logical, data):
        size, = struct.unpack_from("<Q", data)
        kind, = struct.unpack_from("<Q", data, 24)
        count, = struct.unpack_from("<H", data, 44)
        assert count == 1, (kind, count)
        physical, = struct.unpack_from("<Q", data, 56)
        chunks[logical] = (size, kind, physical)

    def parse_chunks(self, data, pos, end):
        chunks = {}
        while pos < end:
            _, kind, logical = struct.unpack_from("<QBQ", data, pos)
            assert kind == 228
            pos += 17
            self.add_chunk(chunks, logical, data[pos:])
            pos += 80
        assert pos == end
        return chunks

    def physical(self, logical):
        for start, (size, _, physical) in self.chunks.items():
            if start <= logical < start + size:
                return physical + logical - start
        raise AssertionError(logical)

    def unused(self, kind):
        return next(start + (1 << 20) for start, (_, flags, _) in self.chunks.items()
                    if flags == kind)

    def leaf(self, logical):
        block = self.read(self.physical(logical), NODE)
        count, level = struct.unpack_from("<IB", block, 96)
        assert level == 0
        result = {}
        for slot in range(count):
            owner, key, off, pos, size = struct.unpack_from("<QBQII", block, HEADER + 25 * slot)
            result[owner, key, off] = block[HEADER + pos:HEADER + pos + size]
        return block[:HEADER], result

    def write_leaf(self, logical, header, items, generation=None):
        block = header + bytearray(NODE - HEADER)
        struct.pack_into("<Q", block, 48, logical)
        struct.pack_into("<I", block, 96, len(items))
        if generation is not None:
            struct.pack_into("<Q", block, 80, generation)
        end = NODE - HEADER
        assert end >= sum(map(len, items.values())) + len(items) * 25
        for slot, (key, data) in enumerate(sorted(items.items())):
            end -= len(data)
            struct.pack_into("<QBQII", block, HEADER + slot * 25, *key, end, len(data))
            block[HEADER + end:HEADER + end + len(data)] = data
        self.write(self.physical(logical), seal(block))


def encode(data, use_zstd):
    if not use_zstd:
        return 1, zlib.compress(data)
    lib = C.CDLL(ctypes.util.find_library("zstd"))
    lib.ZSTD_compress.argtypes = [C.c_void_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_int]
    lib.ZSTD_compress.restype = C.c_size_t
    output = C.create_string_buffer(BLOCK)
    size = lib.ZSTD_compress(output, len(output), data, len(data), 3)
    assert size < len(output)
    return 3, output.raw[:size]


def install_history(fp, payload, use_zstd):
    image = Image(fp)
    generation, root = struct.unpack_from("<QQ", image.super, 72)
    root_header, roots = image.leaf(root)
    fs_root, = struct.unpack_from("<Q", roots[5, 132, 0], 176)
    fs_header, items = image.leaf(fs_root)
    root_block = image.unused(4)
    old_fs = root_block + NODE
    old_data = image.unused(1)
    for spare in (root_block, old_fs, old_data):
        assert not any(image.read(image.physical(spare)))

    inodes = {}
    for key, data in list(items.items()):
        if key[1] in (84, 96):
            name = bytes(data[30:])
            if name in (b"regular", b"inline", b"copy"):
                inodes[name], = struct.unpack_from("<Q", data)
            if name == b"regular":
                data[30:] = b"oldname"
                if key[1] == 84:
                    del items[key]
                    items[key[0], key[1], crc(b"oldname", 0xfffffffe)] = data
    ino = inodes[b"regular"]
    compression, stored = encode(b"prefix\0".ljust(BLOCK, b"-") + payload, use_zstd)
    stored = stored.ljust(BLOCK, b"\0")
    image.write(image.physical(old_data), stored)
    extent = items[ino, 108, 0]
    extent[16] = compression
    struct.pack_into("<Q", extent, 8, 2 * BLOCK)
    struct.pack_into("<QQQQ", extent, 21, old_data, BLOCK, BLOCK, BLOCK)
    struct.pack_into("<Q", items[ino, 1, 0], 16, BLOCK)

    old_inline = b"historical inline\n" * 6
    ino_inline = inodes[b"inline"]
    extent = items[ino_inline, 108, 0]
    extent[16] = 1
    struct.pack_into("<Q", extent, 8, len(old_inline))
    extent[21:] = zlib.compress(old_inline)
    struct.pack_into("<Q", items[ino_inline, 1, 0], 16, len(old_inline))
    struct.pack_into("<Q", items[ino_inline, 1, 0], 0, generation - 1)
    image.write_leaf(old_fs, fs_header, items)

    _, current = image.leaf(fs_root)
    live_extent = current[ino, 108, 0]
    live_data, live_size = struct.unpack_from("<QQ", live_extent, 21)
    copy = inodes[b"copy"]
    current[copy, 108, 0] = live_extent[:]
    struct.pack_into("<QQ", current[copy, 108, 0], 37, BLOCK, BLOCK)
    image.write_leaf(fs_root, fs_header, current)
    extent_root, = struct.unpack_from("<Q", roots[2, 132, 0], 176)
    extent_header, extents = image.leaf(extent_root)
    backing = extents[live_data, 168, live_size]
    refs, = struct.unpack_from("<Q", backing)
    struct.pack_into("<Q", backing, 0, refs + (2 if use_zstd else 1))
    direct_ref = struct.pack("<QQQI", 5, copy, (1 << 64) - BLOCK, 1)
    if use_zstd:
        extents[live_data, 178, 0] = direct_ref
        extents[live_data, 184, fs_root] = struct.pack("<I", 1)
    else:
        backing.extend(bytes([178]) + direct_ref)
    image.write_leaf(extent_root, extent_header, extents)

    csum_root, = struct.unpack_from("<Q", roots[7, 132, 0], 176)
    csum_header, sums = image.leaf(csum_root)
    sums[CSUM_OBJECTID, 128, old_data] = struct.pack("<I", checksum(stored))
    image.write_leaf(csum_root, csum_header, sums)

    old_root_item = roots[5, 132, 0][:]
    struct.pack_into("<Q", old_root_item, 176, old_fs)
    old_roots = {**roots, (5, 132, 0): old_root_item}
    image.write_leaf(root_block, root_header, old_roots)

    origin = old_root_item[247:263]
    assert any(origin)
    for subvol, parent in ((256, origin), (257, b"s" * 16), (258, b"\0" * 16)):
        snapshot = old_root_item[:]
        snapshot[247:263] = bytes([subvol - 141]) * 16
        snapshot[263:279] = parent
        roots[subvol, 132, generation] = snapshot
    image.write_leaf(root, root_header, roots, generation + 1)
    for physical in SUPER:
        superblock = image.read(physical)
        struct.pack_into("<Q", superblock, 72, generation + 1)
        chunk_generation, = struct.unpack_from("<Q", superblock, 164)
        superblock[BACKUPS:BACKUPS + 4 * 168] = bytes(4 * 168)
        struct.pack_into("<QQQQ", superblock, BACKUPS, root_block, generation,
                         image.chunk_root, chunk_generation)
        image.write(physical, seal(superblock))
    return ino, copy, old_inline, image.physical(old_data), image.physical(root_block)


def run(path, cmd):
    return subprocess.run([R2, "-NNqn", "-e", "scr.color=0", "-c", cmd, str(path)],
                          cwd=path.parent, check=True, capture_output=True)


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    source = directory / "source"
    source.mkdir()
    (source / "regular").write_bytes(b"N" * (3 * BLOCK))
    (source / "inline").write_bytes(b"current inline\n")
    (source / "copy").write_bytes(b"N" * BLOCK)
    old_payload = (b"verified old content\n" * BLOCK)[:BLOCK]
    for use_zstd in (False, True):
        if use_zstd and not ctypes.util.find_library("zstd"):
            continue
        image = directory / "history.img"
        with image.open("wb") as fp:
            fp.truncate(128 << 20)
        subprocess.run(["mkfs.btrfs", "-q", "-m", "single", "-n", "16k", "-r", str(source),
                        str(image)], check=True)
        with image.open("r+b") as fp:
            ino, copy, inline, sector, root = install_history(fp, old_payload, use_zstd)
        shared = json.loads(run(image, "m /b; m:btrfs sharedj /b /regular").stdout)
        assert shared["status"] == ("partial" if use_zstd else "complete"), shared
        assert shared["unresolved_backrefs"] == int(use_zstd), shared
        [reference] = shared["references"]
        assert reference["subvolid"] == 5 and reference["inode"] == copy, reference
        [overlap] = reference["ranges"]
        assert (overlap["seed_offset"], overlap["file_offset"], overlap["size"]) == (BLOCK, 0, BLOCK), overlap
        result = json.loads(run(image, "m /b btrfs 0; m:btrfs historyj /b /regular").stdout)
        help_text = run(image, "m /b; m:? @m:/b").stdout
        assert help_text.startswith(b"Usage: m:history[j] /path/within/mount\n"), help_text
        assert b"m:sharedj /path/within/mount\n" in help_text, help_text
        assert result["status"] == "complete", result
        assert [(v["source"], v["subvolid"], v["match"]) for v in result["versions"]] == [
            ("current", 5, "inode"), ("snapshot", 256, "inode"),
            ("snapshot", 257, "inode"), ("backup", 5, "inode")], result
        generic = json.loads(run(image, "m /b; mivj /b/regular").stdout)
        assert generic["status"] == result["status"], generic
        assert [(v["source"], v["id"], v["transaction"], v["mount_options"]) for v in generic["versions"]] == [
            (v["source"], v["inode"], v["transaction"], v["mount_options"]) for v in result["versions"]], generic
        retained = json.loads(run(image, "m /b; mdxvj /b/regular").stdout)
        assert [(v["source"], v["object"], v["mount_options"]) for v in retained] == [
            (v["source"], v["object_id"], v["mount_options"]) for v in generic["versions"][1:]], retained
        by_id = json.loads(run(image, f"m /b; mivj /b {ino}").stdout)
        assert [v["match"] for v in by_id["versions"]] == ["identity"] * 4, by_id
        old = result["versions"][-1]
        [extent] = old["extents"]
        assert extent["physical"] == sector and extent["extent_offset"] == BLOCK, extent
        assert extent["compression"] == (3 if use_zstd else 1), extent
        options = old["mount_options"]
        mounted = f"m /old btrfs 0 {options}"
        if extent["decodable"]:
            assert run(image, "m /b; mgv `mdxvj /b/regular~{[2].ref}` -").stdout == old_payload
            for index in (2, 3):
                ref = f"`mivj /b/regular~{{versions[{index}].ref}}`"
                assert run(image, f"m /b; mgv {ref} -").stdout == old_payload
                mapped = json.loads(run(image, f"m /b; miej {ref}").stdout)
                assert mapped["status"] == "complete" and mapped["ranges"][0]["size"] == BLOCK, mapped
            recovery = run(image, f"{mounted}; mgx /old {ino} -")
            assert recovery.stdout == old_payload, recovery
            recovery = run(image, f"m /s btrfs 0 subvolid=257,verify; mgx /s {ino} -")
            assert recovery.stdout == old_payload, recovery
        elif not use_zstd:
            raise AssertionError("test requires a build with zlib enabled")
        recovery = run(image, f"{mounted}; mc /old/inline")
        assert recovery.stdout == inline + b"\n", recovery
        inline_history = json.loads(run(image, "m /b; m:btrfs historyj /b /inline").stdout)
        assert [v["match"] for v in inline_history["versions"]] == ["inode"] + ["path_only"] * 3, inline_history
        recovered = json.loads(run(image, "m /b; m:btrfs historyj /b /oldname").stdout)
        assert all(v["match"] == "path_only" for v in recovered["versions"])
        assert any(v["source"] == "backup" for v in recovered["versions"]), recovered
        with image.open("r+b") as fp:
            fp.seek(sector)
            fp.write(b"\xff")
        if extent["decodable"]:
            recovery = run(image, f"{mounted}; mgx /old {ino} -")
            assert not recovery.stdout and b"cannot verify Btrfs data sector" in recovery.stderr, recovery
        with image.open("r+b") as fp:
            fp.seek(root)
            fp.write(b"\xff" * 4)
        result = json.loads(run(image, "m /b; m:btrfs historyj /b /regular").stdout)
        assert result["status"] == "partial" and result["unreadable_backup_slots"] == [0], result
        result = json.loads(run(image, "m /b; mivj /b/regular").stdout)
        assert result["status"] == "partial" and len(result["versions"]) == 3, result

print("Btrfs history, snapshot lineage, shared ranges and checked decompression passed")
