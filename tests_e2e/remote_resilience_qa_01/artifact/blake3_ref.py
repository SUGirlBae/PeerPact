"""Pure-Python 3 stdlib BLAKE3 reference hasher for M2 artifact QA.

Follows the official BLAKE3 specification (single-threaded, 32-byte digest).
Intended for independent cross-checking of unit-test vectors and bounded
payloads (e.g. <= 8 MiB) without modifying Cargo.toml or installing packages.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO

OUT_LEN = 32
KEY_LEN = 32
BLOCK_LEN = 64
CHUNK_LEN = 1024

CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _compress(
    cv: tuple[int, ...],
    block_words: list[int],
    block_len: int,
    counter: int,
    flags: int,
) -> list[int]:
    m = block_words
    s0, s1, s2, s3, s4, s5, s6, s7 = cv
    s8, s9, s10, s11 = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
    s12 = counter & _MASK32
    s13 = (counter >> 32) & _MASK32
    s14 = block_len
    s15 = flags

    for r in range(7):
        # Column rounds
        s0 = (s0 + s4 + m[0]) & _MASK32
        s12 = _rotr32(s12 ^ s0, 16)
        s8 = (s8 + s12) & _MASK32
        s4 = _rotr32(s4 ^ s8, 12)
        s0 = (s0 + s4 + m[1]) & _MASK32
        s12 = _rotr32(s12 ^ s0, 8)
        s8 = (s8 + s12) & _MASK32
        s4 = _rotr32(s4 ^ s8, 7)

        s1 = (s1 + s5 + m[2]) & _MASK32
        s13 = _rotr32(s13 ^ s1, 16)
        s9 = (s9 + s13) & _MASK32
        s5 = _rotr32(s5 ^ s9, 12)
        s1 = (s1 + s5 + m[3]) & _MASK32
        s13 = _rotr32(s13 ^ s1, 8)
        s9 = (s9 + s13) & _MASK32
        s5 = _rotr32(s5 ^ s9, 7)

        s2 = (s2 + s6 + m[4]) & _MASK32
        s14 = _rotr32(s14 ^ s2, 16)
        s10 = (s10 + s14) & _MASK32
        s6 = _rotr32(s6 ^ s10, 12)
        s2 = (s2 + s6 + m[5]) & _MASK32
        s14 = _rotr32(s14 ^ s2, 8)
        s10 = (s10 + s14) & _MASK32
        s6 = _rotr32(s6 ^ s10, 7)

        s3 = (s3 + s7 + m[6]) & _MASK32
        s15 = _rotr32(s15 ^ s3, 16)
        s11 = (s11 + s15) & _MASK32
        s7 = _rotr32(s7 ^ s11, 12)
        s3 = (s3 + s7 + m[7]) & _MASK32
        s15 = _rotr32(s15 ^ s3, 8)
        s11 = (s11 + s15) & _MASK32
        s7 = _rotr32(s7 ^ s11, 7)

        # Diagonal rounds
        s0 = (s0 + s5 + m[8]) & _MASK32
        s15 = _rotr32(s15 ^ s0, 16)
        s10 = (s10 + s15) & _MASK32
        s5 = _rotr32(s5 ^ s10, 12)
        s0 = (s0 + s5 + m[9]) & _MASK32
        s15 = _rotr32(s15 ^ s0, 8)
        s10 = (s10 + s15) & _MASK32
        s5 = _rotr32(s5 ^ s10, 7)

        s1 = (s1 + s6 + m[10]) & _MASK32
        s12 = _rotr32(s12 ^ s1, 16)
        s11 = (s11 + s12) & _MASK32
        s6 = _rotr32(s6 ^ s11, 12)
        s1 = (s1 + s6 + m[11]) & _MASK32
        s12 = _rotr32(s12 ^ s1, 8)
        s11 = (s11 + s12) & _MASK32
        s6 = _rotr32(s6 ^ s11, 7)

        s2 = (s2 + s7 + m[12]) & _MASK32
        s13 = _rotr32(s13 ^ s2, 16)
        s8 = (s8 + s13) & _MASK32
        s7 = _rotr32(s7 ^ s8, 12)
        s2 = (s2 + s7 + m[13]) & _MASK32
        s13 = _rotr32(s13 ^ s2, 8)
        s8 = (s8 + s13) & _MASK32
        s7 = _rotr32(s7 ^ s8, 7)

        s3 = (s3 + s4 + m[14]) & _MASK32
        s14 = _rotr32(s14 ^ s3, 16)
        s9 = (s9 + s14) & _MASK32
        s4 = _rotr32(s4 ^ s9, 12)
        s3 = (s3 + s4 + m[15]) & _MASK32
        s14 = _rotr32(s14 ^ s3, 8)
        s9 = (s9 + s14) & _MASK32
        s4 = _rotr32(s4 ^ s9, 7)

        if r != 6:
            m = [m[i] for i in MSG_PERM]

    return [
        s0 ^ s8,
        s1 ^ s9,
        s2 ^ s10,
        s3 ^ s11,
        s4 ^ s12,
        s5 ^ s13,
        s6 ^ s14,
        s7 ^ s15,
        s8 ^ cv[0],
        s9 ^ cv[1],
        s10 ^ cv[2],
        s11 ^ cv[3],
        s12 ^ cv[4],
        s13 ^ cv[5],
        s14 ^ cv[6],
        s15 ^ cv[7],
    ]


def _words_from_bytes(block: bytes) -> list[int]:
    if len(block) < BLOCK_LEN:
        block = block + b"\x00" * (BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", block))


def _first_8(words: list[int]) -> tuple[int, ...]:
    return tuple(words[:8])


class _Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(
        self,
        input_cv: tuple[int, ...],
        block_words: list[int],
        counter: int,
        block_len: int,
        flags: int,
    ) -> None:
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> tuple[int, ...]:
        return _first_8(
            _compress(self.input_cv, self.block_words, self.block_len, self.counter, self.flags)
        )

    def root_digest(self) -> bytes:
        words = _compress(
            self.input_cv,
            self.block_words,
            self.block_len,
            0,
            self.flags | ROOT,
        )
        return struct.pack("<8I", *words[:8])


class _ChunkState:
    __slots__ = ("cv", "chunk_counter", "buf", "blocks_compressed", "flags")

    def __init__(self, key_words: tuple[int, ...], chunk_counter: int, flags: int = 0) -> None:
        self.cv = key_words
        self.chunk_counter = chunk_counter
        self.buf = bytearray()
        self.blocks_compressed = 0
        self.flags = flags

    def length(self) -> int:
        return BLOCK_LEN * self.blocks_compressed + len(self.buf)

    def _start_flag(self) -> int:
        return CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: bytes | bytearray | memoryview) -> None:
        mv = memoryview(data)
        pos = 0
        total = len(mv)
        while pos < total:
            if len(self.buf) == BLOCK_LEN:
                self.cv = _first_8(
                    _compress(
                        self.cv,
                        _words_from_bytes(bytes(self.buf)),
                        BLOCK_LEN,
                        self.chunk_counter,
                        self.flags | self._start_flag(),
                    )
                )
                self.blocks_compressed += 1
                self.buf.clear()
            take = min(BLOCK_LEN - len(self.buf), total - pos)
            self.buf.extend(mv[pos : pos + take])
            pos += take

    def output(self) -> _Output:
        return _Output(
            self.cv,
            _words_from_bytes(bytes(self.buf)),
            self.chunk_counter,
            len(self.buf),
            self.flags | self._start_flag() | CHUNK_END,
        )


def _parent_output(
    left_cv: tuple[int, ...],
    right_cv: tuple[int, ...],
    key_words: tuple[int, ...],
    flags: int = 0,
) -> _Output:
    return _Output(key_words, list(left_cv) + list(right_cv), 0, BLOCK_LEN, PARENT | flags)


class Blake3Hasher:
    """Streaming BLAKE3 hasher producing the standard 32-byte digest."""

    def __init__(self) -> None:
        self._key_words = IV
        self._chunk = _ChunkState(IV, 0, 0)
        self._cv_stack: list[tuple[int, ...]] = []

    def _add_chunk_cv(self, new_cv: tuple[int, ...], total_chunks: int) -> None:
        while (total_chunks & 1) == 0:
            new_cv = _parent_output(self._cv_stack.pop(), new_cv, self._key_words).chaining_value()
            total_chunks >>= 1
        self._cv_stack.append(new_cv)

    def update(self, data: bytes | bytearray | memoryview) -> None:
        mv = memoryview(data)
        pos = 0
        total = len(mv)
        while pos < total:
            if self._chunk.length() == CHUNK_LEN:
                chunk_cv = self._chunk.output().chaining_value()
                total_chunks = self._chunk.chunk_counter + 1
                self._add_chunk_cv(chunk_cv, total_chunks)
                self._chunk = _ChunkState(self._key_words, total_chunks, 0)
            take = min(CHUNK_LEN - self._chunk.length(), total - pos)
            self._chunk.update(mv[pos : pos + take])
            pos += take

    def digest(self) -> bytes:
        output = self._chunk.output()
        remaining = len(self._cv_stack)
        while remaining > 0:
            remaining -= 1
            output = _parent_output(self._cv_stack[remaining], output.chaining_value(), self._key_words)
        return output.root_digest()

    def hexdigest(self) -> str:
        return self.digest().hex()


def hash_bytes(data: bytes | bytearray | memoryview) -> str:
    h = Blake3Hasher()
    h.update(data)
    return h.hexdigest()


def hash_stream(handle: BinaryIO, buf_size: int = 65536) -> str:
    h = Blake3Hasher()
    buf = bytearray(buf_size)
    mv = memoryview(buf)
    while True:
        n = handle.readinto(buf)
        if not n:
            break
        h.update(mv[:n])
    return h.hexdigest()


def hash_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hash_stream(handle)
