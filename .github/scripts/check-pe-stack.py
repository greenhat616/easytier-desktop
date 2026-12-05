"""Fail unless a Windows image reserves at least the given main-thread stack.

    python check-pe-stack.py <image> [--min BYTES]

etd-ui runs its UI on the main thread, so its build script links it with an
8 MiB stack reserve (Windows' default is 1 MiB). This reads SizeOfStackReserve
from the image's optional header (PE32 or PE32+) and fails closed: an image
that is missing, is not a PE file, or reserves less than --min (default
8 MiB) fails the check.
"""

from pathlib import Path
import struct
import sys

DEFAULT_MIN = 8 * 1024 * 1024


def stack_reserve(path):
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError(f"{path} is not a PE image")
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x20B:  # PE32+: SizeOfStackReserve is a u64 at offset 72
        return struct.unpack_from("<Q", data, optional + 72)[0]
    if magic == 0x10B:  # PE32: a u32 at offset 72
        return struct.unpack_from("<I", data, optional + 72)[0]
    raise ValueError(f"{path} has an unknown optional header magic {magic:#x}")


def main(argv):
    args = list(argv)
    minimum = DEFAULT_MIN
    if "--min" in args:
        i = args.index("--min")
        minimum = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    image = Path(args[0])
    reserve = stack_reserve(image)
    print(f"{image}: SizeOfStackReserve = {reserve} bytes ({reserve / 1048576:g} MiB)")
    if reserve < minimum:
        print(f"{image} reserves less than {minimum} bytes of main-thread stack", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
