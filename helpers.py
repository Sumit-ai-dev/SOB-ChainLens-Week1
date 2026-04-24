import hashlib
from functools import lru_cache


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    return hashlib.new('ripemd160', sha256(data)).digest()


@lru_cache(maxsize=65536)
def encode_base58_check(payload: bytes) -> str:
    BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    data = payload + hash256(payload)[:4]
    num = int.from_bytes(data, 'big')
    encoded = ''
    while num > 0:
        num, rem = divmod(num, 58)
        encoded = BASE58[rem] + encoded
    for byte in data:
        if byte == 0:
            encoded = '1' + encoded
        else:
            break
    return encoded


def _bech32_polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        if b & 1:  chk ^= 0x3b6a57b2
        if b & 2:  chk ^= 0x26508e6d
        if b & 4:  chk ^= 0x1ea119fa
        if b & 8:  chk ^= 0x3d4233dd
        if b & 16: chk ^= 0x2a1462b3
    return chk


def _convert_bits(data, frombits, tobits, pad=True):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


_HRP_BC_EXPANDED = [ord(x) >> 5 for x in 'bc'] + [0] + [ord(x) & 31 for x in 'bc']
_BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


@lru_cache(maxsize=131072)
def encode_bech32(hrp: str, witver: int, witprog: bytes) -> str:
    # Bech32 for v0 (P2WPKH/P2WSH), Bech32m for v1+ (P2TR)
    const = 0x1 if witver == 0 else 0x2bc830a3
    data = [witver] + _convert_bits(witprog, 8, 5)
    hrp_exp = _HRP_BC_EXPANDED if hrp == 'bc' else [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(map(_BECH32_CHARSET.__getitem__, data + checksum))


def reverse_hex(hex_str: str) -> str:
    return bytes.fromhex(hex_str)[::-1].hex()
