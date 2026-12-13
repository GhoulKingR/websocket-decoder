import io
import struct
import enum
import sys
import zlib

class Opcode(enum.IntEnum):
    """Opcode values for WebSocket frames."""

    CONT, TEXT, BINARY = 0x00, 0x01, 0x02
    CLOSE, PING, PONG = 0x08, 0x09, 0x0A

CONT = Opcode.CONT
TEXT = Opcode.TEXT
BINARY = Opcode.BINARY
CLOSE = Opcode.CLOSE
PING = Opcode.PING
PONG = Opcode.PONG

DATA_OPCODES = CONT, TEXT, BINARY
CTRL_OPCODES = CLOSE, PING, PONG

def _apply_mask(data, mask: bytes | bytearray) -> bytes:
    """
    Apply masking to the data of a WebSocket message.

    Args:
        data: Data to mask.
        mask: 4-bytes mask.

    """
    if len(mask) != 4:
        raise ValueError("mask must contain 4 bytes")

    # Python 3.15+ requires C-contiguous buffers for int.from_bytes().
    if isinstance(data, memoryview) and not data.c_contiguous:
        data = bytes(data)

    data_int = int.from_bytes(data, sys.byteorder)
    mask_repeated = mask * (len(data) // 4) + mask[: len(data) % 4]
    mask_int = int.from_bytes(mask_repeated, sys.byteorder)
    return (data_int ^ mask_int).to_bytes(len(data), sys.byteorder)

_EMPTY_UNCOMPRESSED_BLOCK = b"\x00\x00\xff\xff"

_decoder: zlib._Decompress
_decode_cont_data: bool = False
def _deflate(
    opcode: Opcode,
    in_data: bytes,
    fin: bool,
    rsv1: bool,
    rsv2: bool,
    rsv3: bool,
    max_size: int | None,
    remote_max_window_bits: int,
    remote_no_context_takeover: bool
):
    """
    Decode an incoming frame.

    """
    global _decoder, _decode_cont_data

    # Skip control frames.
    if opcode in CTRL_OPCODES:
        return in_data

    # Handle continuation data frames:
    # - skip if the message isn't encoded
    # - reset "decode continuation data" flag if it's a final frame
    if opcode is CONT:
        if not _decode_cont_data:
            return in_data
        if rsv1:
            raise Exception("ProtocolError: RSV1 bit set in continuation frame")
        if fin:
            _decode_cont_data = False

    # Handle text and binary data frames:
    # - skip if the message isn't encoded
    # - unset the rsv1 flag on the first frame of a compressed message
    # - set "decode continuation data" flag if it's a non-final frame
    else:
        if not rsv1:
            return in_data
        if not fin:
            _decode_cont_data = True

        # Re-initialize per-message decoder.
        if remote_no_context_takeover:
            _decoder = zlib.decompressobj(wbits=-remote_max_window_bits)

    # Uncompress data. Protect against zip bombs by preventing zlib from
    # decompressing more than max_length bytes (except when the limit is
    # disabled with max_size = None).
    data: bytes = b''
    if fin and len(in_data) < 2044:
        # Profiling shows that appending four bytes, which makes a copy, is
        # faster than calling decompress() again when data is less than 2kB.
        data = bytes(in_data) + _EMPTY_UNCOMPRESSED_BLOCK
    else:
        data = in_data
    max_length = 0 if max_size is None else max_size
    try:
        data = _decoder.decompress(data, max_length)
        if _decoder.unconsumed_tail:
            raise Exception(f"Payload too big: None/{max_size}")
        if fin and len(in_data) >= 2044:
            # In edge cases, flushing may yield data held back by max_size.
            if _decoder.decompress(_EMPTY_UNCOMPRESSED_BLOCK, 1):
                raise Exception(f"Payload to big None/{max_size}")
    except zlib.error as exc:
        raise Exception("ProtocolError: decompression failed") from exc

    # # Allow garbage collection of the decoder if it won't be reused.
    if fin and remote_no_context_takeover:
        del _decoder

    return data

def decrypt(frame_bytes: bytes, max_window_bits: int, mask: bool=True, max_size=1048576):
    stream = io.BytesIO(frame_bytes)

    data = stream.read(2) # yield from read_exact(2)
    head1, head2 = struct.unpack("!BB", data)

    # While not Pythonic, this is marginally faster than calling bool().
    fin = True if head1 & 0b10000000 else False
    rsv1 = True if head1 & 0b01000000 else False
    rsv2 = True if head1 & 0b00100000 else False
    rsv3 = True if head1 & 0b00010000 else False

    try:
        opcode = Opcode(head1 & 0b00001111)
    except ValueError as exc:
        raise Exception("Invalid Opcode:", exc)
        # raise ProtocolError("invalid opcode") from exc

    if (True if head2 & 0b10000000 else False) != mask:
        raise Exception("Incorrect Masking")
        # raise ProtocolError("incorrect masking")

    length = head2 & 0b01111111
    if length == 126:
        data = stream.read(2) # yield from read_exact(2)
        (length,) = struct.unpack("!H", data)
    elif length == 127:
        data = stream.read(8) # yield from read_exact(8)
        (length,) = struct.unpack("!Q", data)
    if max_size is not None and length > max_size:
        raise Exception(f"Payload too big: {length}/{max_size}")
    if mask:
        mask_bytes = stream.read(4) # yield from read_exact(4)

    # Read the data.
    data = stream.read(length) # yield from read_exact(length)
    if mask:
        data = _apply_mask(data, mask_bytes) # type: ignore

    return _deflate(opcode, data, fin, rsv1, rsv2, rsv3, max_size, max_window_bits, True)
