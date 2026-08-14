"""Generate DAIN's deterministic near-limit load-test file."""

import hashlib
from pathlib import Path


OUTPUT = Path(__file__).resolve().parent.parent / "high-load-24mb.bin"
TARGET_BYTES = 24 * 1024 * 1024
BLOCK_BYTES = 1024 * 1024


def deterministic_block(index: int, size: int) -> bytes:
    """Produce deterministic high-entropy bytes without reading random system state."""
    output = bytearray()
    counter = 0
    seed = b"DAIN-HIGH-LOAD-V1:" + str(index).encode("ascii") + b":"
    while len(output) < size:
        output.extend(hashlib.sha256(seed + str(counter).encode("ascii")).digest())
        counter += 1
    return bytes(output[:size])


def main() -> None:
    with OUTPUT.open("wb") as handle:
        remaining = TARGET_BYTES
        block_index = 0
        while remaining:
            size = min(BLOCK_BYTES, remaining)
            handle.write(deterministic_block(block_index, size))
            remaining -= size
            block_index += 1
    digest = hashlib.sha256(OUTPUT.read_bytes()).hexdigest()
    print("Created %s" % OUTPUT)
    print("Bytes: %d" % OUTPUT.stat().st_size)
    print("SHA-256: %s" % digest)


if __name__ == "__main__":
    main()
