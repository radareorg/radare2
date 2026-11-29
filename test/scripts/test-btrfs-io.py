#!/usr/bin/env python3

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
R2 = os.environ.get("R2", str(ROOT / "binr/radare2/radare2"))
SECTOR = 4096
SUPER = 65536
BACKUP = 64 << 20


def command(*argv, cwd):
    return subprocess.run(argv, cwd=cwd, check=True, text=True, capture_output=True)


def run(image, commands):
    return command(R2, "-NNqn", "-e", "scr.color=0", "-c", commands,
                   str(image), cwd=image.parent).stdout


def make_image(path):
    with path.open("wb") as image:
        image.truncate(128 << 20)


def read_at(path, offset, size):
    with path.open("rb") as image:
        image.seek(offset)
        return image.read(size)


def flip_at(path, offset):
    with path.open("r+b") as image:
        image.seek(offset)
        byte = image.read(1)
        assert byte
        image.seek(offset)
        image.write(bytes([byte[0] ^ 1]))


def extents(image, path, mount="m /b btrfs 0"):
    result = json.loads(run(image, f"{mount}; miej /b/{path}"))
    assert result["status"] == "complete", result
    return result["ranges"]


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    root = work / "root"
    nested = root / "nested"
    nested.mkdir(parents=True)
    inline = b"inline Btrfs data\n"
    (nested / "tiny").write_bytes(inline)
    regular = b"A" * SECTOR + b"B" * SECTOR + b"C" * (34 * SECTOR)
    (root / "regular").write_bytes(regular)
    with (root / "sparse").open("wb") as sparse:
        sparse.write(b"L" * SECTOR)
        sparse.seek(64 * SECTOR)
        sparse.write(b"R" * SECTOR)
    for index in range(220):
        (nested / f"file{index:03}").touch()

    image = work / "btrfs.img"
    make_image(image)
    command("mkfs.btrfs", "-q", "-r", str(root), "-L", "reader-test", str(image), cwd=work)
    details = run(image, "m /b; mn /b")
    assert "Label: reader-test\n" in details and "Superblock: 0x10000\n" in details, details
    names = run(image, "m /b; mdq /b/nested").splitlines()
    assert set(names) == {"tiny", *(f"file{index:03}" for index in range(220))}, names

    [tiny] = extents(image, "nested/tiny")
    assert tiny["logical"] == 0 and tiny["size"] == len(inline) and tiny["flags"] == 2, tiny
    assert read_at(image, tiny["physical"], len(inline)) == inline
    [data] = extents(image, "regular")
    assert data["logical"] == 0 and data["size"] == len(regular) and data["flags"] == 2, data
    assert read_at(image, data["physical"], len(regular)) == regular
    assert run(image, f"m /b; mfo /b {tiny['physical']}").strip() == "/b/nested/tiny"
    assert run(image, f"m /b; mo /b/regular; p8 6 @ {SECTOR - 2}").strip() == "414142424242"
    run(image, "m /b; mg /b/regular")
    assert (work / "regular").read_bytes() == regular

    shifted = work / "shifted.img"
    with shifted.open("wb") as output, image.open("rb") as source:
        output.seek(SECTOR)
        shutil.copyfileobj(source, output)
    [shifted_data] = extents(shifted, "regular", f"m /b btrfs {SECTOR}")
    assert shifted_data["physical"] == data["physical"] + SECTOR, shifted_data

    flip_at(image, SUPER + 64)
    flip_at(image, tiny["physical"])
    details = run(image, "m /b btrfs 0; mn /b")
    assert "Superblock: 0x4000000\n" in details, details
    [other] = extents(image, "nested/tiny")
    assert other["physical"] != tiny["physical"], other
    assert read_at(image, other["physical"], len(inline)) == inline
    assert run(image, "m /b btrfs 0; mc /b/nested/tiny").strip() == inline.decode().strip()

    flip_at(image, other["physical"])
    result = command(R2, "-NNqn", "-c", "m /b btrfs 0; mc /b/nested/tiny", str(image), cwd=work)
    assert inline.decode() not in result.stdout and result.stderr, result
    flip_at(image, BACKUP + 64)
    result = command(R2, "-NNqn", "-c", "m /b btrfs 0", str(image), cwd=work)
    assert "no valid Btrfs CRC32C superblock" in result.stderr, result

    # Conversion supplies actual holes, shared extent offsets and a nested subvolume.
    converted = work / "converted.img"
    make_image(converted)
    command("mke2fs", "-q", "-t", "ext4", "-F", "-d", str(root), str(converted), cwd=work)
    command("btrfs-convert", str(converted), cwd=work)
    ranges = extents(converted, "sparse")
    assert [(r["logical"], r["size"], r["flags"]) for r in ranges] == [
        (0, SECTOR, 2), (SECTOR, 63 * SECTOR, 64), (64 * SECTOR, SECTOR, 2)], ranges
    assert ranges[1]["physical"] == (1 << 64) - 1, ranges
    result = run(converted, f"m /b; mo /b/sparse; p8 6 @ {SECTOR - 2}; p8 6 @ {64 * SECTOR - 2}")
    assert result.splitlines() == ["4c4c00000000", "000052525252"], result
    assert run(converted, "m /b; mdq /b/ext2_saved").strip() == "image"
    assert run(converted, "m /b btrfs 0 subvolid=256; mdq /b").strip() == "image"
    shared = json.loads(run(converted, "m /b; m:btrfs sharedj /b /sparse"))
    [original] = shared["references"]
    assert shared["status"] == "complete" and original["subvolid"] == 256, shared
    assert sorted((item["seed_offset"], item["size"]) for item in original["ranges"]) == [
        (0, SECTOR), (64 * SECTOR, SECTOR)], shared

print("Btrfs read-only mounts, extents and metadata mirrors passed")
