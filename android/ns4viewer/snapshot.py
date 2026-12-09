#!/usr/bin/env python3
"""Convert a verified NS4 VI message to the viewer's lossless snapshot files."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib

HEADER = struct.Struct("!13I")


def chunk(tag, data):
    return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", zlib.crc32(tag + data))


def export(source, directory):
    with source.open("rb") as stream:
        (magic, version, width, height, pitch, fmt, size, seq_high, seq_low,
         nvmap, slot, fence_id, fence_value) = HEADER.unpack(stream.read(HEADER.size))
        sequence = (seq_high << 32) | seq_low
        if (magic != 0x4e533446 or version != 1 or not 1 <= width <= 2048
                or not 1 <= height <= 2048 or fmt != 1 or pitch != width * 4
                or size != pitch * height or size > 0x800000
                or not sequence or not nvmap or slot >= 16):
            raise ValueError("invalid VI geometry or source")
        tiled_digest = stream.read(64).decode("ascii")
        rgba_digest = stream.read(64).decode("ascii")
        rgba = stream.read(size + 1)
    if (len(rgba) != size or not re.fullmatch("[0-9a-f]{64}", tiled_digest)
            or hashlib.sha256(rgba).hexdigest() != rgba_digest):
        raise ValueError("invalid VI length or digest")
    compressor = zlib.compressobj()
    compressed = [
        compressor.compress(b"\0" + rgba[row:row + pitch]) for row in range(0, size, pitch)
    ]
    compressed.append(compressor.flush())
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack("!2I5B", width, height, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", b"".join(compressed)) + chunk(b"IEND", b""))
    metadata = dict(seq=sequence, width=width, height=height, nvmap=nvmap, slot=slot, fence_id=fence_id,
                    fence_value=fence_value, source_sha256=tiled_digest, rgba_sha256=rgba_digest)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "snapshot.png").write_bytes(png)
    (directory / "snapshot.meta").write_text("".join(f"{key}={value}\n" for key, value in metadata.items()))
    report = dict(metadata, pixels=width*height,
                  rgb_nonzero=sum(bool(rgba[i] or rgba[i+1] or rgba[i+2]) for i in range(0,size,4)),
                  alpha_nonzero=sum(bool(value) for value in rgba[3::4]))
    (directory / "snapshot.json").write_text(json.dumps(report, indent=2)+"\n")
    return report


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("snapshot.py VI_MESSAGE OUTPUT_DIRECTORY")
    print(json.dumps(export(Path(sys.argv[1]), Path(sys.argv[2])),indent=2))
