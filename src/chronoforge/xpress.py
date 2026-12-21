"""Bounded XPRESS Huffman decompression for ordinary MAM\x04 Prefetch.

Original implementation following Microsoft MS-XCA section 2.2.4.
The declared output size is mandatory. CRC-bearing MAM variants are not
accepted until their integrity semantics are independently validated.
"""
import struct

MAX_SIZE = 64 * 1024 * 1024


def _table(header):
    lengths = [n for byte in header for n in (byte & 15, byte >> 4)]
    table = []
    for bits in range(1, 16):
        for symbol, length in enumerate(lengths):
            if bits == length:
                count = 1 << (15 - bits)
                if len(table) + count > 32768:
                    raise ValueError("oversubscribed XPRESS Huffman tree")
                table.extend([(symbol, bits)] * count)
    if len(table) != 32768:
        raise ValueError("incomplete XPRESS Huffman tree")
    return table


class _Words:
    def __init__(self, data, pos):
        self.data, self.pos = data, pos
        self.window = (self.read_int(2) << 16) | self.read_int(2)
        self.extra = 16

    def read_int(self, size):
        if self.pos + size > len(self.data):
            raise ValueError("truncated XPRESS input")
        value = int.from_bytes(self.data[self.pos:self.pos + size], "little")
        self.pos += size
        return value

    def peek(self, bits):
        return self.window >> (32 - bits) if bits else 0

    def drop(self, bits):
        self.window = (self.window << bits) & 0xffffffff
        self.extra -= bits
        if self.extra < 0:
            self.window |= self.read_int(2) << -self.extra
            self.extra += 16


def decompress(data, expected):
    if not 0 < expected <= MAX_SIZE or not 0 < len(data) <= MAX_SIZE:
        raise ValueError("XPRESS input/output size outside policy")
    output = bytearray()
    position = 0
    while len(output) < expected:
        if len(data) - position < 260:
            raise ValueError("truncated XPRESS block")
        table = _table(data[position:position + 256])
        words = _Words(data, position + 256)
        end = min(expected, len(output) + 65536)
        while len(output) < end:
            symbol, width = table[words.peek(15)]
            words.drop(width)
            if symbol < 256:
                output.append(symbol)
                continue
            offset_bits, length = divmod(symbol - 256, 16)
            if length == 15:
                extra = words.read_int(1)
                if extra == 255:
                    length = words.read_int(2)
                    if length == 0:
                        length = words.read_int(4)
                    if length < 15:
                        raise ValueError("invalid XPRESS extended length")
                else:
                    length += extra
            length += 3
            distance = (1 << offset_bits) + words.peek(offset_bits)
            words.drop(offset_bits)
            if distance > len(output) or length > expected - len(output):
                raise ValueError("XPRESS match exceeds output bounds")
            # Repeat the preceding pattern for overlapping matches; never
            # allocate more than the independently bounded expected output.
            pattern = output[-distance:]
            quotient, remainder = divmod(length, distance)
            output.extend(pattern * quotient + pattern[:remainder])
        position = words.pos
    # The final word may have prefetched the terminator. Accept only the
    # conventional zero-byte padding before rejecting surplus blocks/data.
    if len(data) - position > 2 or any(data[position:]):
        raise ValueError("unexpected trailing XPRESS data")
    return bytes(output)


def unpack_mam(data):
    if len(data) < 8 or data[:4] != b"MAM\x04":
        raise ValueError("unsupported MAM signature/CRC variant")
    expected = struct.unpack_from("<I", data, 4)[0]
    if expected < 84:
        raise ValueError("invalid MAM declared SCCA size")
    return decompress(data[8:], expected)
