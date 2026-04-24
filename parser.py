import struct
from typing import Tuple, List, Dict, Any
from helpers import hash256, reverse_hex


def read_varint(data: bytes, offset: int) -> Tuple[int, int]:
    first = data[offset]
    if first < 0xfd:
        return first, offset + 1
    elif first == 0xfd:
        return struct.unpack('<H', data[offset + 1:offset + 3])[0], offset + 3
    elif first == 0xfe:
        return struct.unpack('<I', data[offset + 1:offset + 5])[0], offset + 5
    else:
        return struct.unpack('<Q', data[offset + 1:offset + 9])[0], offset + 9


def encode_varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    elif n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    elif n <= 0xffffffff:
        return b'\xfe' + struct.pack('<I', n)
    else:
        return b'\xff' + struct.pack('<Q', n)


def read_bytes(data: bytes, offset: int, length: int) -> Tuple[bytes, int]:
    return data[offset:offset + length], offset + length


def parse_transaction(raw_tx_hex: str) -> Dict[str, Any]:
    raw = bytes.fromhex(raw_tx_hex)
    offset = 0

    version = struct.unpack('<I', raw[offset:offset + 4])[0]; offset += 4

    is_segwit = len(raw) > offset + 1 and raw[offset] == 0x00 and raw[offset + 1] == 0x01
    if is_segwit:
        offset += 2

    input_count, offset = read_varint(raw, offset)
    inputs = []
    for _ in range(input_count):
        txid_bytes, offset = read_bytes(raw, offset, 32)
        vout = struct.unpack('<I', raw[offset:offset + 4])[0]; offset += 4
        sig_len, offset = read_varint(raw, offset)
        sig, offset = read_bytes(raw, offset, sig_len)
        sequence = struct.unpack('<I', raw[offset:offset + 4])[0]; offset += 4
        inputs.append({
            'txid': txid_bytes[::-1].hex(),
            'vout': vout,
            'script_sig_hex': sig.hex(),
            'sequence': sequence
        })

    output_count, offset = read_varint(raw, offset)
    outputs = []
    for i in range(output_count):
        value = struct.unpack('<Q', raw[offset:offset + 8])[0]; offset += 8
        spk_len, offset = read_varint(raw, offset)
        spk, offset = read_bytes(raw, offset, spk_len)
        outputs.append({'n': i, 'value_sats': value, 'script_pubkey_hex': spk.hex()})

    witness_data = []
    if is_segwit:
        for _ in range(input_count):
            count, offset = read_varint(raw, offset)
            items = []
            for _ in range(count):
                item_len, offset = read_varint(raw, offset)
                item, offset = read_bytes(raw, offset, item_len)
                items.append(item.hex())
            witness_data.append(items)
    else:
        witness_data = [[] for _ in range(input_count)]

    locktime = struct.unpack('<I', raw[offset:offset + 4])[0]; offset += 4

    # Validate: all bytes must be exactly consumed (no leftover, no short-read)
    if offset != len(raw):
        raise ValueError(
            f'Malformed transaction: parsed {offset} bytes but raw_tx has {len(raw)} bytes '
            f'({"leftover" if offset < len(raw) else "overread"} by {abs(len(raw) - offset)} bytes)'
        )

    if is_segwit:
        nw = bytearray()
        nw += struct.pack('<I', version)
        nw += encode_varint(input_count)
        for inp in inputs:
            nw += bytes.fromhex(inp['txid'])[::-1]
            nw += struct.pack('<I', inp['vout'])
            ss = bytes.fromhex(inp['script_sig_hex'])
            nw += encode_varint(len(ss)) + ss
            nw += struct.pack('<I', inp['sequence'])
        nw += encode_varint(output_count)
        for out in outputs:
            nw += struct.pack('<Q', out['value_sats'])
            spk = bytes.fromhex(out['script_pubkey_hex'])
            nw += encode_varint(len(spk)) + spk
        nw += struct.pack('<I', locktime)
        non_witness_bytes = bytes(nw)
    else:
        non_witness_bytes = raw

    return {
        'version': version,
        'inputs': inputs,
        'outputs': outputs,
        'witness_data': witness_data,
        'locktime': locktime,
        'is_segwit': is_segwit,
        'raw_bytes': raw,
        'non_witness_bytes': non_witness_bytes
    }


def compute_txid(parsed_tx: Dict[str, Any]) -> str:
    return hash256(parsed_tx['non_witness_bytes'])[::-1].hex()


def compute_wtxid(parsed_tx: Dict[str, Any]):
    if not parsed_tx['is_segwit']:
        return None
    return hash256(parsed_tx['raw_bytes'])[::-1].hex()


def compute_weight_and_size(parsed_tx: Dict[str, Any]) -> Dict[str, int]:
    total = len(parsed_tx['raw_bytes'])
    nw = len(parsed_tx['non_witness_bytes'])
    if parsed_tx['is_segwit']:
        witness_data_size = total - nw - 2
        weight = nw * 4 + 2 + witness_data_size
        witness_size = 2 + witness_data_size
    else:
        witness_size = 0
        weight = nw * 4
    return {
        'size_bytes': total,
        'non_witness_bytes': nw,
        'witness_bytes': witness_size,
        'weight': weight,
        'vbytes': (weight + 3) // 4
    }
