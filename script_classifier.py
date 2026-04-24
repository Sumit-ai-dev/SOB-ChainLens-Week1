from functools import lru_cache
from typing import Optional, Dict, Any, Tuple
from helpers import encode_base58_check, encode_bech32


OPCODES = {
    0x00: 'OP_0', 0x4c: 'OP_PUSHDATA1', 0x4d: 'OP_PUSHDATA2', 0x4e: 'OP_PUSHDATA4',
    0x4f: 'OP_1NEGATE', 0x51: 'OP_1', 0x52: 'OP_2', 0x53: 'OP_3', 0x54: 'OP_4',
    0x55: 'OP_5', 0x56: 'OP_6', 0x57: 'OP_7', 0x58: 'OP_8', 0x59: 'OP_9',
    0x5a: 'OP_10', 0x5b: 'OP_11', 0x5c: 'OP_12', 0x5d: 'OP_13', 0x5e: 'OP_14',
    0x5f: 'OP_15', 0x60: 'OP_16', 0x61: 'OP_NOP', 0x63: 'OP_IF', 0x64: 'OP_NOTIF',
    0x67: 'OP_ELSE', 0x68: 'OP_ENDIF', 0x69: 'OP_VERIFY', 0x6a: 'OP_RETURN',
    0x6b: 'OP_TOALTSTACK', 0x6c: 'OP_FROMALTSTACK', 0x6d: 'OP_2DROP',
    0x6e: 'OP_2DUP', 0x6f: 'OP_3DUP', 0x70: 'OP_2OVER', 0x71: 'OP_2ROT',
    0x72: 'OP_2SWAP', 0x73: 'OP_IFDUP', 0x74: 'OP_DEPTH', 0x75: 'OP_DROP',
    0x76: 'OP_DUP', 0x77: 'OP_NIP', 0x78: 'OP_OVER', 0x79: 'OP_PICK',
    0x7a: 'OP_ROLL', 0x7b: 'OP_ROT', 0x7c: 'OP_SWAP', 0x7d: 'OP_TUCK',
    0x82: 'OP_SIZE', 0x87: 'OP_EQUAL', 0x88: 'OP_EQUALVERIFY', 0x8b: 'OP_1ADD',
    0x8c: 'OP_1SUB', 0x8f: 'OP_NEGATE', 0x90: 'OP_ABS', 0x91: 'OP_NOT',
    0x92: 'OP_0NOTEQUAL', 0x93: 'OP_ADD', 0x94: 'OP_SUB', 0x9a: 'OP_BOOLAND',
    0x9b: 'OP_BOOLOR', 0x9c: 'OP_NUMEQUAL', 0x9d: 'OP_NUMEQUALVERIFY',
    0x9e: 'OP_NUMNOTEQUAL', 0x9f: 'OP_LESSTHAN', 0xa0: 'OP_GREATERTHAN',
    0xa1: 'OP_LESSTHANOREQUAL', 0xa2: 'OP_GREATERTHANOREQUAL', 0xa3: 'OP_MIN',
    0xa4: 'OP_MAX', 0xa5: 'OP_WITHIN', 0xa6: 'OP_RIPEMD160', 0xa7: 'OP_SHA1',
    0xa8: 'OP_SHA256', 0xa9: 'OP_HASH160', 0xaa: 'OP_HASH256',
    0xab: 'OP_CODESEPARATOR', 0xac: 'OP_CHECKSIG', 0xad: 'OP_CHECKSIGVERIFY',
    0xae: 'OP_CHECKMULTISIG', 0xaf: 'OP_CHECKMULTISIGVERIFY',
    0xb1: 'OP_CHECKLOCKTIMEVERIFY', 0xb2: 'OP_CHECKSEQUENCEVERIFY',
}


@lru_cache(maxsize=65536)
def classify_output_script(script_hex: str) -> Tuple[str, Optional[str]]:
    if not script_hex:
        return 'unknown', None

    s = bytes.fromhex(script_hex)

    # P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    if len(s) == 25 and s[0] == 0x76 and s[1] == 0xa9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == 0xac:
        return 'p2pkh', encode_base58_check(b'\x00' + s[3:23])

    # P2SH: OP_HASH160 <20 bytes> OP_EQUAL
    if len(s) == 23 and s[0] == 0xa9 and s[1] == 0x14 and s[22] == 0x87:
        return 'p2sh', encode_base58_check(b'\x05' + s[2:22])

    # P2WPKH: OP_0 <20 bytes>
    if len(s) == 22 and s[0] == 0x00 and s[1] == 0x14:
        return 'p2wpkh', encode_bech32('bc', 0, s[2:22])

    # P2WSH: OP_0 <32 bytes>
    if len(s) == 34 and s[0] == 0x00 and s[1] == 0x20:
        return 'p2wsh', encode_bech32('bc', 0, s[2:34])

    # P2TR: OP_1 <32 bytes>
    if len(s) == 34 and s[0] == 0x51 and s[1] == 0x20:
        return 'p2tr', encode_bech32('bc', 1, s[2:34])

    # OP_RETURN
    if s[0] == 0x6a:
        return 'op_return', None

    return 'unknown', None


def classify_input_script(script_sig_hex: str, witness: list, prevout_script_hex: str) -> Tuple[str, Optional[str]]:
    has_witness = bool(witness and any(w for w in witness))
    has_scriptsig = bool(script_sig_hex)

    prevout_type, prevout_addr = classify_output_script(prevout_script_hex)

    if prevout_type == 'p2tr' and has_witness:
        if len(witness) == 1 and len(bytes.fromhex(witness[0])) in (64, 65):
            return 'p2tr_keypath', prevout_addr
        if len(witness) > 1:
            return 'p2tr_scriptpath', prevout_addr

    if prevout_type == 'p2wpkh' and has_witness:
        return 'p2wpkh', prevout_addr

    if prevout_type == 'p2wsh' and has_witness:
        return 'p2wsh', prevout_addr

    if prevout_type == 'p2sh' and has_witness and has_scriptsig:
        ss = bytes.fromhex(script_sig_hex)
        if len(ss) > 1:
            first = ss[0]
            redeem = ss[1:1 + first] if 1 <= first <= 75 else ss[1:]
            if len(redeem) == 22 and redeem[0] == 0x00 and redeem[1] == 0x14:
                return 'p2sh-p2wpkh', encode_bech32('bc', 0, redeem[2:22])
            if len(redeem) == 34 and redeem[0] == 0x00 and redeem[1] == 0x20:
                return 'p2sh-p2wsh', encode_bech32('bc', 0, redeem[2:34])

    if prevout_type == 'p2pkh' and not has_witness:
        return 'p2pkh', prevout_addr

    return 'unknown', None


@lru_cache(maxsize=65536)
def disassemble_script(script_hex: str) -> str:
    if not script_hex:
        return ''

    s = bytes.fromhex(script_hex)
    tokens = []
    i = 0

    while i < len(s):
        op = s[i]
        if 1 <= op <= 75:
            n = op
            data = s[i + 1:i + 1 + n]
            tokens.append(f'OP_PUSHBYTES_{n} {data.hex()}')
            i += 1 + n
        elif op == 0x4c:
            n = s[i + 1]
            data = s[i + 2:i + 2 + n]
            tokens.append(f'OP_PUSHDATA1 {data.hex()}')
            i += 2 + n
        elif op == 0x4d:
            n = int.from_bytes(s[i + 1:i + 3], 'little')
            data = s[i + 3:i + 3 + n]
            tokens.append(f'OP_PUSHDATA2 {data.hex()}')
            i += 3 + n
        elif op == 0x4e:
            n = int.from_bytes(s[i + 1:i + 5], 'little')
            data = s[i + 5:i + 5 + n]
            tokens.append(f'OP_PUSHDATA4 {data.hex()}')
            i += 5 + n
        elif op in OPCODES:
            tokens.append(OPCODES[op])
            i += 1
        else:
            tokens.append(f'OP_UNKNOWN_0x{op:02x}')
            i += 1

    return ' '.join(tokens)


def _collect_pushes(script_bytes: bytes, start: int) -> bytes:
    """Walk push opcodes and return concatenated data."""
    parts = []
    i = start
    while i < len(script_bytes):
        op = script_bytes[i]
        if 1 <= op <= 75:
            parts.append(script_bytes[i + 1:i + 1 + op])
            i += 1 + op
        elif op == 0x4c:
            n = script_bytes[i + 1]; parts.append(script_bytes[i + 2:i + 2 + n]); i += 2 + n
        elif op == 0x4d:
            n = int.from_bytes(script_bytes[i + 1:i + 3], 'little'); parts.append(script_bytes[i + 3:i + 3 + n]); i += 3 + n
        elif op == 0x4e:
            n = int.from_bytes(script_bytes[i + 1:i + 5], 'little'); parts.append(script_bytes[i + 5:i + 5 + n]); i += 5 + n
        else:
            break
    return b''.join(parts)


def parse_op_return(script_hex: str) -> Dict[str, Any]:
    if not script_hex:
        return {'op_return_data_hex': '', 'op_return_data_utf8': None, 'op_return_protocol': 'unknown'}

    s = bytes.fromhex(script_hex)
    if not s or s[0] != 0x6a:
        return {'op_return_data_hex': '', 'op_return_data_utf8': None, 'op_return_protocol': 'unknown'}

    data = _collect_pushes(s, 1)
    data_hex = data.hex()

    try:
        data_utf8 = data.decode('utf-8')
    except UnicodeDecodeError:
        data_utf8 = None

    if data_hex.startswith('6f6d6e69'):
        protocol = 'omni'
    elif data_hex.startswith('0109f91102'):
        protocol = 'opentimestamps'
    else:
        protocol = 'unknown'

    return {'op_return_data_hex': data_hex, 'op_return_data_utf8': data_utf8, 'op_return_protocol': protocol}
