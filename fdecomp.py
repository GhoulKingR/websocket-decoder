import io
import struct
import enum
import sys
import zlib
import secrets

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

    # Allow garbage collection of the decoder if it won't be reused.
    if fin and remote_no_context_takeover:
        del _decoder

    return data

def decode(
    frame_bytes: bytes,
    max_window_bits: int = 12,
    mask: bool = True,
    max_size: int = 1048576
):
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

    if (True if head2 & 0b10000000 else False) != mask:
        raise Exception("Incorrect Masking")

    length = head2 & 0b01111111
    if length == 126:
        data = stream.read(2)
        (length,) = struct.unpack("!H", data)
    elif length == 127:
        data = stream.read(8)
        (length,) = struct.unpack("!Q", data)
    if max_size is not None and length > max_size:
        raise Exception(f"Payload too big: {length}/{max_size}")
    if mask:
        mask_bytes = stream.read(4)

    # Read the data.
    data = stream.read(length)
    if mask:
        data = _apply_mask(data, mask_bytes) # type: ignore

    return _deflate(opcode, data, fin, rsv1, rsv2, rsv3, max_size, max_window_bits, True)


_encoder: zlib._Compress
_compress_settings = {}
_decode_cont_data: bool = False
def _inflate(
    frame_data: bytes,
    opcode: Opcode,
    fin: bool,
    rsv1: bool,
    rsv2: bool,
    rsv3: bool,
    max_size: int | None,
    local_max_window_bits: int,
    local_no_context_takeover: bool
):
    global _encoder, _compress_settings
    # Skip control frames.
    if opcode in CTRL_OPCODES:
        return frame_data

    # Since we always encode messages, there's no "encode continuation
    # data" flag similar to "decode continuation data" at this time.
    if opcode is not CONT:
        # Re-initialize per-message decoder.
        if local_no_context_takeover:
            _encoder = zlib.compressobj(
                wbits=-local_max_window_bits,
                **_compress_settings,
            )

    # Compress data.
    data: bytes
    data = _encoder.compress(frame_data) + _encoder.flush(zlib.Z_SYNC_FLUSH)
    if fin:
        # Sync flush generates between 5 or 6 bytes, ending with the bytes
        # 0x00 0x00 0xff 0xff, which must be removed.
        assert data[-4:] == _EMPTY_UNCOMPRESSED_BLOCK
        data = data[:-4]

    # Allow garbage collection of the encoder if it won't be reused.
    if fin and local_no_context_takeover:
        del _encoder

    return data

def encode(
    in_data: bytes,
    max_window_bits: int = 12,
    mask: bool = False,
    opcode: Opcode = Opcode.TEXT,
    fin: bool = True,
    rsv1: bool = False,
    rsv2: bool = False,
    rsv3: bool = False,
    max_size: int = 1048576
) -> bytes:
    in_data = _inflate(in_data, opcode, fin, rsv1, rsv2, rsv3, max_size, max_window_bits, True)
    rsv1 = opcode is not CONT
    output = io.BytesIO()

    # Prepare the header.
    head1 = (
        (0b10000000 if fin else 0)
        | (0b01000000 if rsv1 else 0)
        | (0b00100000 if rsv2 else 0)
        | (0b00010000 if rsv3 else 0)
        | opcode
    )

    head2 = 0b10000000 if mask else 0

    length = len(in_data)
    if length < 126:
        output.write(struct.pack("!BB", head1, head2 | length))
    elif length < 65536:
        output.write(struct.pack("!BBH", head1, head2 | 126, length))
    else:
        output.write(struct.pack("!BBQ", head1, head2 | 127, length))

    if mask:
        mask_bytes = secrets.token_bytes(4)
        output.write(mask_bytes)

    # Prepare the data.
    data: bytes
    if mask:
        data = _apply_mask(in_data, mask_bytes)   # type: ignore
    else:
        data = in_data
    output.write(data)

    return output.getvalue()
