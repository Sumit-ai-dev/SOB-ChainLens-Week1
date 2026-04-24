#!/usr/bin/env python3
"""
test_hidden_fixtures.py - Tests for all hidden fixture categories from README

Covers every scenario listed under "Hidden fixture categories" in README.md
Run with: python3 tests/test_hidden_fixtures.py
"""

import sys
import os
import json
import struct

# Add parent dir to path so we can import cli modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli import analyze_transaction, error_json
from parser import parse_transaction, compute_txid, compute_wtxid, compute_weight_and_size
from script_classifier import classify_output_script, classify_input_script, disassemble_script
from analyzer import detect_rbf, analyze_locktime, analyze_sequence

PASS = 0
FAIL = 0

def check(label, condition, got=None, expected=None):
    global PASS, FAIL
    if condition:
        print(f"  ✅ PASS: {label}")
        PASS += 1
    else:
        print(f"  ❌ FAIL: {label}")
        if got is not None:
            print(f"       got:      {got}")
        if expected is not None:
            print(f"       expected: {expected}")
        FAIL += 1

def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")

# ─────────────────────────────────────────────────────────────
# HELPER: build a minimal raw tx
# ─────────────────────────────────────────────────────────────
def make_legacy_tx(inputs, outputs, version=1, locktime=0):
    """Build a raw legacy tx hex from simple dicts."""
    def varint(n):
        if n < 0xfd: return bytes([n])
        elif n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
        elif n <= 0xffffffff: return b'\xfe' + struct.pack('<I', n)
        else: return b'\xff' + struct.pack('<Q', n)

    raw = struct.pack('<I', version)
    raw += varint(len(inputs))
    for inp in inputs:
        raw += bytes.fromhex(inp['txid'])[::-1]
        raw += struct.pack('<I', inp['vout'])
        ss = bytes.fromhex(inp.get('script_sig', ''))
        raw += varint(len(ss)) + ss
        raw += struct.pack('<I', inp.get('sequence', 0xffffffff))
    raw += varint(len(outputs))
    for out in outputs:
        raw += struct.pack('<Q', out['value_sats'])
        spk = bytes.fromhex(out['script_pubkey_hex'])
        raw += varint(len(spk)) + spk
    raw += struct.pack('<I', locktime)
    return raw.hex()


def make_segwit_tx(inputs, outputs, witnesses, version=2, locktime=0):
    """Build a raw segwit tx hex."""
    def varint(n):
        if n < 0xfd: return bytes([n])
        elif n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
        elif n <= 0xffffffff: return b'\xfe' + struct.pack('<I', n)
        else: return b'\xff' + struct.pack('<Q', n)

    raw = struct.pack('<I', version)
    raw += b'\x00\x01'  # marker + flag
    raw += varint(len(inputs))
    for inp in inputs:
        raw += bytes.fromhex(inp['txid'])[::-1]
        raw += struct.pack('<I', inp['vout'])
        ss = bytes.fromhex(inp.get('script_sig', ''))
        raw += varint(len(ss)) + ss
        raw += struct.pack('<I', inp.get('sequence', 0xffffffff))
    raw += varint(len(outputs))
    for out in outputs:
        raw += struct.pack('<Q', out['value_sats'])
        spk = bytes.fromhex(out['script_pubkey_hex'])
        raw += varint(len(spk)) + spk
    for wit_items in witnesses:
        raw += varint(len(wit_items))
        for item in wit_items:
            b = bytes.fromhex(item)
            raw += varint(len(b)) + b
    raw += struct.pack('<I', locktime)
    return raw.hex()


# ─────────────────────────────────────────────────────────────
# 1. TAPROOT KEYPATH SPEND
# ─────────────────────────────────────────────────────────────
section("1. Taproot keypath spend (1 witness item, 64 bytes)")

# P2TR output: OP_1 <32-byte x-only pubkey>
taproot_pubkey = 'aa' * 32
taproot_spk = '5120' + taproot_pubkey

# 64-byte Schnorr signature
schnorr_sig_64 = 'bb' * 64

raw_tx = make_segwit_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}],
    witnesses=[[schnorr_sig_64]]
)
fixture = {
    'network': 'mainnet',
    'raw_tx': raw_tx,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': taproot_spk}]
}
result = analyze_transaction(fixture)
check("ok == true", result.get('ok') == True, result.get('ok'))
check("segwit == true", result.get('segwit') == True)
check("vin[0].script_type == p2tr_keypath", result['vin'][0]['script_type'] == 'p2tr_keypath',
      result['vin'][0]['script_type'])
check("vin[0].address is not null", result['vin'][0]['address'] is not None)
check("fee_sats == 1000", result['fee_sats'] == 1000, result['fee_sats'])


# ─────────────────────────────────────────────────────────────
# 2. TAPROOT SCRIPTPATH SPEND
# ─────────────────────────────────────────────────────────────
section("2. Taproot scriptpath spend (multiple witness items, control block 0xc0/0xc1)")

# Taproot scriptpath: witness has [script_data, script, control_block]
# control block starts with 0xc0 (leaf version 0xc0 = tapscript)
control_block = 'c0' + 'dd'*32  # 0xc0 + 32-byte internal key
script_item = 'ee' * 10
sig_item = 'ff' * 64

raw_tx2 = make_segwit_tx(
    inputs=[{'txid': 'bb'*32, 'vout': 1, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 8000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}],
    witnesses=[[sig_item, script_item, control_block]]
)
fixture2 = {
    'network': 'mainnet',
    'raw_tx': raw_tx2,
    'prevouts': [{'txid': 'bb'*32, 'vout': 1, 'value_sats': 10000, 'script_pubkey_hex': taproot_spk}]
}
result2 = analyze_transaction(fixture2)
check("ok == true", result2.get('ok') == True)
check("vin[0].script_type == p2tr_scriptpath", result2['vin'][0]['script_type'] == 'p2tr_scriptpath',
      result2['vin'][0]['script_type'])


# ─────────────────────────────────────────────────────────────
# 3. P2SH-P2WPKH (nested SegWit)
# ─────────────────────────────────────────────────────────────
section("3. P2SH-P2WPKH input (nested SegWit)")

# P2SH prevout wrapping P2WPKH
# redeem script = 0014{20-byte pubkey hash}
pubkey_hash = '11' * 20
redeem_script = '0014' + pubkey_hash
# P2SH script = OP_HASH160 <20-byte hash of redeem_script> OP_EQUAL
import hashlib
rs_bytes = bytes.fromhex(redeem_script)
rs_hash = hashlib.new('ripemd160', hashlib.sha256(rs_bytes).digest()).digest().hex()
p2sh_spk = 'a914' + rs_hash + '87'

# scriptSig = push(redeem_script)
rs_len = len(rs_bytes)
script_sig = f'{rs_len:02x}' + redeem_script

# witness = [sig, pubkey]
sig = 'aa' * 71
pubkey = '02' + 'bb' * 32

raw_tx3 = make_segwit_tx(
    inputs=[{'txid': 'cc'*32, 'vout': 0, 'script_sig': script_sig, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'}],
    witnesses=[[sig, pubkey]]
)
fixture3 = {
    'network': 'mainnet',
    'raw_tx': raw_tx3,
    'prevouts': [{'txid': 'cc'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2sh_spk}]
}
result3 = analyze_transaction(fixture3)
check("ok == true", result3.get('ok') == True, result3)
check("vin[0].script_type == p2sh-p2wpkh", result3['vin'][0]['script_type'] == 'p2sh-p2wpkh',
      result3['vin'][0]['script_type'])
check("vin[0].address starts with bc1", result3['vin'][0]['address'] and result3['vin'][0]['address'].startswith('bc1'),
      result3['vin'][0]['address'])


# ─────────────────────────────────────────────────────────────
# 4. P2SH-P2WSH (nested SegWit multisig)
# ─────────────────────────────────────────────────────────────
section("4. P2SH-P2WSH input (nested SegWit multisig)")

# witness_script = OP_1 <pubkey> OP_1 OP_CHECKMULTISIG (simple 1-of-1)
pubkey_bytes = bytes.fromhex('02' + 'aa'*32)
witness_script_bytes = bytes([0x51, len(pubkey_bytes)]) + pubkey_bytes + bytes([0x51, 0xae])
ws_hex = witness_script_bytes.hex()

# P2WSH: OP_0 <sha256(witness_script)>
ws_hash = hashlib.sha256(witness_script_bytes).digest().hex()
p2wsh_spk = '0020' + ws_hash

# P2SH wrapping P2WSH
p2wsh_bytes = bytes.fromhex(p2wsh_spk)
p2wsh_hash = hashlib.new('ripemd160', hashlib.sha256(p2wsh_bytes).digest()).digest().hex()
p2sh_of_p2wsh_spk = 'a914' + p2wsh_hash + '87'

# scriptSig = push(p2wsh_script)
p2wsh_len = len(p2wsh_bytes)
script_sig4 = f'{p2wsh_len:02x}' + p2wsh_spk

raw_tx4 = make_segwit_tx(
    inputs=[{'txid': 'dd'*32, 'vout': 0, 'script_sig': script_sig4, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'ee'*20 + '88ac'}],
    witnesses=[['', 'aa'*71, ws_hex]]
)
fixture4 = {
    'network': 'mainnet',
    'raw_tx': raw_tx4,
    'prevouts': [{'txid': 'dd'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2sh_of_p2wsh_spk}]
}
result4 = analyze_transaction(fixture4)
check("ok == true", result4.get('ok') == True, result4)
check("vin[0].script_type == p2sh-p2wsh", result4['vin'][0]['script_type'] == 'p2sh-p2wsh',
      result4['vin'][0]['script_type'])
check("vin[0].witness_script_asm present", 'witness_script_asm' in result4['vin'][0],
      result4['vin'][0].keys())


# ─────────────────────────────────────────────────────────────
# 5. P2WSH with complex witnessScript
# ─────────────────────────────────────────────────────────────
section("5. P2WSH input with complex witnessScript")

# witness_script = OP_2 <pk1> <pk2> OP_2 OP_CHECKMULTISIG (2-of-2)
pk1 = bytes.fromhex('02' + 'aa'*32)
pk2 = bytes.fromhex('03' + 'bb'*32)
ws2_bytes = bytes([0x52, len(pk1)]) + pk1 + bytes([len(pk2)]) + pk2 + bytes([0x52, 0xae])
ws2_hex = ws2_bytes.hex()
ws2_hash = hashlib.sha256(ws2_bytes).digest().hex()
p2wsh2_spk = '0020' + ws2_hash

raw_tx5 = make_segwit_tx(
    inputs=[{'txid': 'ee'*32, 'vout': 0, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 8000, 'script_pubkey_hex': '76a914' + 'ff'*20 + '88ac'}],
    witnesses=[['', 'aa'*71, 'bb'*71, ws2_hex]]
)
fixture5 = {
    'network': 'mainnet',
    'raw_tx': raw_tx5,
    'prevouts': [{'txid': 'ee'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2wsh2_spk}]
}
result5 = analyze_transaction(fixture5)
check("ok == true", result5.get('ok') == True, result5)
check("vin[0].script_type == p2wsh", result5['vin'][0]['script_type'] == 'p2wsh',
      result5['vin'][0]['script_type'])
check("vin[0].witness_script_asm present", 'witness_script_asm' in result5['vin'][0])


# ─────────────────────────────────────────────────────────────
# 6. RBF SIGNALING (sequence = 0xFFFFFFFD)
# ─────────────────────────────────────────────────────────────
section("6. Transaction with RBF signaling (sequence = 0xFFFFFFFD)")

raw_tx6 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xFFFFFFFD}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture6 = {
    'network': 'mainnet',
    'raw_tx': raw_tx6,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result6 = analyze_transaction(fixture6)
check("ok == true", result6.get('ok') == True)
check("rbf_signaling == true", result6.get('rbf_signaling') == True, result6.get('rbf_signaling'))
check("RBF_SIGNALING warning present", any(w['code'] == 'RBF_SIGNALING' for w in result6.get('warnings', [])))


# ─────────────────────────────────────────────────────────────
# 7. RELATIVE TIMELOCK - BLOCKS (BIP68)
# ─────────────────────────────────────────────────────────────
section("7. Transaction with relative timelock (BIP68 - blocks)")

# sequence with bit 31 clear, bit 22 clear, lower 16 bits = 10 blocks
seq_blocks = 10  # 10 blocks relative lock
raw_tx7 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': seq_blocks}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture7 = {
    'network': 'mainnet',
    'raw_tx': raw_tx7,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result7 = analyze_transaction(fixture7)
check("ok == true", result7.get('ok') == True)
rt = result7['vin'][0]['relative_timelock']
check("relative_timelock.enabled == true", rt['enabled'] == True, rt)
check("relative_timelock.type == blocks", rt.get('type') == 'blocks', rt.get('type'))
check("relative_timelock.value == 10", rt.get('value') == 10, rt.get('value'))


# ─────────────────────────────────────────────────────────────
# 8. RELATIVE TIMELOCK - TIME (BIP68)
# ─────────────────────────────────────────────────────────────
section("8. Transaction with relative timelock (BIP68 - time)")

# bit 22 set = time-based, value = 5 → 5 * 512 = 2560 seconds
seq_time = (1 << 22) | 5
raw_tx8 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': seq_time}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture8 = {
    'network': 'mainnet',
    'raw_tx': raw_tx8,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result8 = analyze_transaction(fixture8)
check("ok == true", result8.get('ok') == True)
rt8 = result8['vin'][0]['relative_timelock']
check("relative_timelock.enabled == true", rt8['enabled'] == True)
check("relative_timelock.type == time", rt8.get('type') == 'time', rt8.get('type'))
check("relative_timelock.value == 2560", rt8.get('value') == 2560, rt8.get('value'))


# ─────────────────────────────────────────────────────────────
# 9. ABSOLUTE LOCKTIME - BLOCK HEIGHT
# ─────────────────────────────────────────────────────────────
section("9. Transaction with absolute locktime (block height)")

raw_tx9 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}],  # non-final
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}],
    locktime=800000
)
fixture9 = {
    'network': 'mainnet',
    'raw_tx': raw_tx9,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result9 = analyze_transaction(fixture9)
check("ok == true", result9.get('ok') == True)
check("locktime_type == block_height", result9.get('locktime_type') == 'block_height', result9.get('locktime_type'))
check("locktime_value == 800000", result9.get('locktime_value') == 800000, result9.get('locktime_value'))


# ─────────────────────────────────────────────────────────────
# 10. ABSOLUTE LOCKTIME - UNIX TIMESTAMP
# ─────────────────────────────────────────────────────────────
section("10. Transaction with absolute locktime (unix timestamp)")

raw_tx10 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}],
    locktime=1700000000  # > 500_000_000 → unix timestamp
)
fixture10 = {
    'network': 'mainnet',
    'raw_tx': raw_tx10,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result10 = analyze_transaction(fixture10)
check("ok == true", result10.get('ok') == True)
check("locktime_type == unix_timestamp", result10.get('locktime_type') == 'unix_timestamp', result10.get('locktime_type'))
check("locktime_value == 1700000000", result10.get('locktime_value') == 1700000000)


# ─────────────────────────────────────────────────────────────
# 11. OP_RETURN with OP_PUSHDATA1
# ─────────────────────────────────────────────────────────────
section("11. OP_RETURN with OP_PUSHDATA1")

# OP_RETURN OP_PUSHDATA1 <len> <data>
data = 'ab' * 80  # 80 bytes > 75 so needs PUSHDATA1
data_bytes = bytes.fromhex(data)
op_return_script = bytes([0x6a, 0x4c, len(data_bytes)]) + data_bytes
op_return_hex = op_return_script.hex()

raw_tx11 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}],
    outputs=[
        {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},
        {'value_sats': 0, 'script_pubkey_hex': op_return_hex}
    ]
)
fixture11 = {
    'network': 'mainnet',
    'raw_tx': raw_tx11,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result11 = analyze_transaction(fixture11)
check("ok == true", result11.get('ok') == True, result11)
op_out = result11['vout'][1]
check("vout[1].script_type == op_return", op_out['script_type'] == 'op_return', op_out['script_type'])
check("op_return_data_hex == data", op_out.get('op_return_data_hex') == data, op_out.get('op_return_data_hex')[:20] + '...')


# ─────────────────────────────────────────────────────────────
# 12. OP_RETURN with MULTIPLE PUSHES
# ─────────────────────────────────────────────────────────────
section("12. OP_RETURN with multiple pushes (concatenated)")

part1 = 'aabbcc'
part2 = 'ddeeff'
# OP_RETURN <push 3 bytes> <push 3 bytes>
op_return_multi = bytes([0x6a, 3]) + bytes.fromhex(part1) + bytes([3]) + bytes.fromhex(part2)
op_return_multi_hex = op_return_multi.hex()

raw_tx12 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[
        {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},
        {'value_sats': 0, 'script_pubkey_hex': op_return_multi_hex}
    ]
)
fixture12 = {
    'network': 'mainnet',
    'raw_tx': raw_tx12,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result12 = analyze_transaction(fixture12)
check("ok == true", result12.get('ok') == True)
op_out12 = result12['vout'][1]
check("op_return_data_hex == concatenated", op_out12.get('op_return_data_hex') == part1 + part2,
      op_out12.get('op_return_data_hex'))


# ─────────────────────────────────────────────────────────────
# 13. OP_RETURN with OMNI prefix
# ─────────────────────────────────────────────────────────────
section("13. OP_RETURN with Omni prefix (6f6d6e69)")

omni_data = '6f6d6e69' + 'aabbccdd' * 5
omni_bytes = bytes.fromhex(omni_data)
op_return_omni = bytes([0x6a, len(omni_bytes)]) + omni_bytes
op_return_omni_hex = op_return_omni.hex()

raw_tx13 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[
        {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},
        {'value_sats': 0, 'script_pubkey_hex': op_return_omni_hex}
    ]
)
fixture13 = {
    'network': 'mainnet',
    'raw_tx': raw_tx13,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result13 = analyze_transaction(fixture13)
check("ok == true", result13.get('ok') == True)
op_out13 = result13['vout'][1]
check("op_return_protocol == omni", op_out13.get('op_return_protocol') == 'omni', op_out13.get('op_return_protocol'))


# ─────────────────────────────────────────────────────────────
# 14. OP_RETURN with non-UTF8 binary data
# ─────────────────────────────────────────────────────────────
section("14. OP_RETURN with non-UTF8 binary data")

binary_data = 'ff fe fd fc'  # invalid UTF-8
binary_bytes = bytes([0xff, 0xfe, 0xfd, 0xfc])
op_return_binary = bytes([0x6a, 4]) + binary_bytes
op_return_binary_hex = op_return_binary.hex()

raw_tx14 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[
        {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},
        {'value_sats': 0, 'script_pubkey_hex': op_return_binary_hex}
    ]
)
fixture14 = {
    'network': 'mainnet',
    'raw_tx': raw_tx14,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result14 = analyze_transaction(fixture14)
check("ok == true", result14.get('ok') == True)
op_out14 = result14['vout'][1]
check("op_return_data_utf8 == null (non-UTF8)", op_out14.get('op_return_data_utf8') is None,
      op_out14.get('op_return_data_utf8'))
check("op_return_data_hex present", op_out14.get('op_return_data_hex') == 'fffefdfc',
      op_out14.get('op_return_data_hex'))


# ─────────────────────────────────────────────────────────────
# 15. ALL INPUTS HAVE DISABLED RELATIVE TIMELOCKS (bit 31 set)
# ─────────────────────────────────────────────────────────────
section("15. All inputs with disabled relative timelocks (bit 31 set)")

seq_disabled = 0x80000000 | 100  # bit 31 set = disabled
raw_tx15 = make_legacy_tx(
    inputs=[
        {'txid': 'aa'*32, 'vout': 0, 'sequence': seq_disabled},
        {'txid': 'bb'*32, 'vout': 1, 'sequence': seq_disabled}
    ],
    outputs=[{'value_sats': 18000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
)
fixture15 = {
    'network': 'mainnet',
    'raw_tx': raw_tx15,
    'prevouts': [
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'},
        {'txid': 'bb'*32, 'vout': 1, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'ee'*20 + '88ac'}
    ]
}
result15 = analyze_transaction(fixture15)
check("ok == true", result15.get('ok') == True)
check("vin[0].relative_timelock.enabled == false", result15['vin'][0]['relative_timelock']['enabled'] == False,
      result15['vin'][0]['relative_timelock'])
check("vin[1].relative_timelock.enabled == false", result15['vin'][1]['relative_timelock']['enabled'] == False)
# BIP125: RBF is signaled if ANY input has sequence < 0xfffffffe, regardless of bit 31
# 0x80000064 < 0xfffffffe → True, so rbf_signaling IS true here
check("rbf_signaling == true (0x80000064 < 0xfffffffe per BIP125)", result15.get('rbf_signaling') == True, result15.get('rbf_signaling'))


# ─────────────────────────────────────────────────────────────
# 16. MIXING RBF AND NON-RBF INPUTS
# ─────────────────────────────────────────────────────────────
section("16. Transaction mixing RBF-signaling and non-signaling inputs")

raw_tx16 = make_legacy_tx(
    inputs=[
        {'txid': 'aa'*32, 'vout': 0, 'sequence': 0xFFFFFFFD},  # RBF
        {'txid': 'bb'*32, 'vout': 0, 'sequence': 0xFFFFFFFF},  # not RBF
    ],
    outputs=[{'value_sats': 18000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
)
fixture16 = {
    'network': 'mainnet',
    'raw_tx': raw_tx16,
    'prevouts': [
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'},
        {'txid': 'bb'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'ee'*20 + '88ac'}
    ]
}
result16 = analyze_transaction(fixture16)
check("ok == true", result16.get('ok') == True)
check("rbf_signaling == true (any input signals)", result16.get('rbf_signaling') == True, result16.get('rbf_signaling'))
check("RBF_SIGNALING warning present", any(w['code'] == 'RBF_SIGNALING' for w in result16.get('warnings', [])))


# ─────────────────────────────────────────────────────────────
# 17. HIGH FEE WARNING
# ─────────────────────────────────────────────────────────────
section("17. HIGH_FEE warning (fee > 1,000,000 sats)")

raw_tx17 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[{'value_sats': 100, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture17 = {
    'network': 'mainnet',
    'raw_tx': raw_tx17,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 2_000_000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result17 = analyze_transaction(fixture17)
check("ok == true", result17.get('ok') == True)
check("HIGH_FEE warning present", any(w['code'] == 'HIGH_FEE' for w in result17.get('warnings', [])),
      result17.get('warnings'))


# ─────────────────────────────────────────────────────────────
# 18. DUST OUTPUT WARNING
# ─────────────────────────────────────────────────────────────
section("18. DUST_OUTPUT warning (output < 546 sats)")

raw_tx18 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[
        {'value_sats': 100, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},  # dust!
        {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}
    ]
)
fixture18 = {
    'network': 'mainnet',
    'raw_tx': raw_tx18,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'}]
}
result18 = analyze_transaction(fixture18)
check("ok == true", result18.get('ok') == True)
check("DUST_OUTPUT warning present", any(w['code'] == 'DUST_OUTPUT' for w in result18.get('warnings', [])),
      result18.get('warnings'))


# ─────────────────────────────────────────────────────────────
# 19. UNKNOWN OUTPUT SCRIPT WARNING
# ─────────────────────────────────────────────────────────────
section("19. UNKNOWN_OUTPUT_SCRIPT warning")

raw_tx19 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[
        {'value_sats': 9000, 'script_pubkey_hex': 'deadbeef'}  # unknown script
    ]
)
fixture19 = {
    'network': 'mainnet',
    'raw_tx': raw_tx19,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result19 = analyze_transaction(fixture19)
check("ok == true", result19.get('ok') == True)
check("UNKNOWN_OUTPUT_SCRIPT warning present",
      any(w['code'] == 'UNKNOWN_OUTPUT_SCRIPT' for w in result19.get('warnings', [])),
      result19.get('warnings'))


# ─────────────────────────────────────────────────────────────
# 20. PREVOUT VALIDATION - MISSING PREVOUT
# ─────────────────────────────────────────────────────────────
section("20. Error: missing prevout")

raw_tx20 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture20 = {
    'network': 'mainnet',
    'raw_tx': raw_tx20,
    'prevouts': []  # missing!
}
result20 = analyze_transaction(fixture20)
check("ok == false (missing prevout)", result20.get('ok') == False, result20.get('ok'))
check("error.code present", 'error' in result20 and 'code' in result20['error'])


# ─────────────────────────────────────────────────────────────
# 21. PREVOUT VALIDATION - DUPLICATE PREVOUT
# ─────────────────────────────────────────────────────────────
section("21. Error: duplicate prevout")

raw_tx21 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture21 = {
    'network': 'mainnet',
    'raw_tx': raw_tx21,
    'prevouts': [
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'},
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}  # dup
    ]
}
result21 = analyze_transaction(fixture21)
check("ok == false (duplicate prevout)", result21.get('ok') == False, result21.get('ok'))
check("error.code present", 'error' in result21 and 'code' in result21['error'])


# ─────────────────────────────────────────────────────────────
# 22. PREVOUT VALIDATION - EXTRA PREVOUT (not matching any input)
# ─────────────────────────────────────────────────────────────
section("22. Error: extra prevout (doesn't match any input)")

raw_tx22 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture22 = {
    'network': 'mainnet',
    'raw_tx': raw_tx22,
    'prevouts': [
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'},
        {'txid': 'ff'*32, 'vout': 5, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}  # extra
    ]
}
result22 = analyze_transaction(fixture22)
check("ok == false (extra prevout)", result22.get('ok') == False, result22.get('ok'))


# ─────────────────────────────────────────────────────────────
# 23. SEGWIT SAVINGS CALCULATION
# ─────────────────────────────────────────────────────────────
section("23. SegWit savings calculation")

# P2WPKH spend
p2wpkh_spk = '0014' + '11'*20
sig_item = 'aa' * 71
pubkey_item = '02' + 'bb'*32

raw_tx23 = make_segwit_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}],
    witnesses=[[sig_item, pubkey_item]]
)
fixture23 = {
    'network': 'mainnet',
    'raw_tx': raw_tx23,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2wpkh_spk}]
}
result23 = analyze_transaction(fixture23)
check("ok == true", result23.get('ok') == True)
check("segwit == true", result23.get('segwit') == True)
ss = result23.get('segwit_savings')
check("segwit_savings is not null", ss is not None, ss)
check("segwit_savings.witness_bytes > 0", ss and ss.get('witness_bytes', 0) > 0)
check("segwit_savings.savings_pct > 0", ss and ss.get('savings_pct', 0) > 0, ss)
check("weight_if_legacy > weight_actual", ss and ss['weight_if_legacy'] > ss['weight_actual'])


# ─────────────────────────────────────────────────────────────
# 24. NON-SEGWIT: segwit_savings == null
# ─────────────────────────────────────────────────────────────
section("24. Non-SegWit transaction: segwit_savings == null")

raw_tx24 = make_legacy_tx(
    inputs=[{'txid': 'aa'*32, 'vout': 0}],
    outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
)
fixture24 = {
    'network': 'mainnet',
    'raw_tx': raw_tx24,
    'prevouts': [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
}
result24 = analyze_transaction(fixture24)
check("ok == true", result24.get('ok') == True)
check("segwit == false", result24.get('segwit') == False)
check("segwit_savings == null", result24.get('segwit_savings') is None, result24.get('segwit_savings'))
check("wtxid == null", result24.get('wtxid') is None, result24.get('wtxid'))


# ─────────────────────────────────────────────────────────────
# 25. SCRIPT DISASSEMBLY - ALL PUSH TYPES
# ─────────────────────────────────────────────────────────────
section("25. Script disassembly - all push opcode types")

# Direct push (0x01-0x4b): 0x02 = push 2 bytes, then 2 bytes of data
asm1 = disassemble_script('020102')  # push 2 bytes: 01 02
check("Direct push: OP_PUSHBYTES_2", 'OP_PUSHBYTES_2' in asm1, asm1)

# OP_PUSHDATA1 (0x4c)
data_76 = 'aa' * 76
asm2 = disassemble_script(f'4c4c{data_76}')  # 0x4c len=76 data
check("OP_PUSHDATA1 in asm", 'OP_PUSHDATA1' in asm2, asm2)

# OP_0
asm3 = disassemble_script('00')
check("OP_0 disassembly", asm3 == 'OP_0', asm3)

# OP_1 through OP_16
asm4 = disassemble_script('51')  # OP_1
check("OP_1 disassembly", asm4 == 'OP_1', asm4)

asm5 = disassemble_script('60')  # OP_16
check("OP_16 disassembly", asm5 == 'OP_16', asm5)

# Empty script
asm6 = disassemble_script('')
check("Empty script → empty string", asm6 == '', repr(asm6))

# Unknown opcode
asm7 = disassemble_script('ba')  # 0xba not in standard opcodes
check("Unknown opcode → OP_UNKNOWN_0xba", 'OP_UNKNOWN_0xba' in asm7, asm7)


# ─────────────────────────────────────────────────────────────
# 26. OUTPUT SCRIPT CLASSIFICATION - ALL TYPES
# ─────────────────────────────────────────────────────────────
section("26. Output script classification - all types")

# P2PKH
t, addr = classify_output_script('76a914' + 'aa'*20 + '88ac')
check("P2PKH classified", t == 'p2pkh', t)
check("P2PKH address starts with 1", addr and addr.startswith('1'), addr)

# P2SH
t, addr = classify_output_script('a914' + 'bb'*20 + '87')
check("P2SH classified", t == 'p2sh', t)
check("P2SH address starts with 3", addr and addr.startswith('3'), addr)

# P2WPKH
t, addr = classify_output_script('0014' + 'cc'*20)
check("P2WPKH classified", t == 'p2wpkh', t)
check("P2WPKH address starts with bc1q", addr and addr.startswith('bc1q'), addr)

# P2WSH
t, addr = classify_output_script('0020' + 'dd'*32)
check("P2WSH classified", t == 'p2wsh', t)
check("P2WSH address starts with bc1q", addr and addr.startswith('bc1q'), addr)

# P2TR
t, addr = classify_output_script('5120' + 'ee'*32)
check("P2TR classified", t == 'p2tr', t)
check("P2TR address starts with bc1p", addr and addr.startswith('bc1p'), addr)

# OP_RETURN
t, addr = classify_output_script('6a04deadbeef')
check("OP_RETURN classified", t == 'op_return', t)
check("OP_RETURN address is null", addr is None, addr)

# Unknown
t, addr = classify_output_script('deadbeef')
check("Unknown classified", t == 'unknown', t)
check("Unknown address is null", addr is None, addr)


# ─────────────────────────────────────────────────────────────
# 27. LOCKTIME = 0 → type "none"
# ─────────────────────────────────────────────────────────────
section("27. Locktime = 0 → type 'none'")

info = analyze_locktime(0)
check("locktime_type == none", info['locktime_type'] == 'none', info['locktime_type'])

info2 = analyze_locktime(499999999)
check("locktime 499999999 → block_height", info2['locktime_type'] == 'block_height', info2['locktime_type'])

info3 = analyze_locktime(500000000)
check("locktime 500000000 → unix_timestamp", info3['locktime_type'] == 'unix_timestamp', info3['locktime_type'])


# ─────────────────────────────────────────────────────────────
# 28. PREVOUT UNORDERED (match by txid:vout not position)
# ─────────────────────────────────────────────────────────────
section("28. Prevouts unordered - match by (txid, vout)")

raw_tx28 = make_legacy_tx(
    inputs=[
        {'txid': 'aa'*32, 'vout': 0},
        {'txid': 'bb'*32, 'vout': 1}
    ],
    outputs=[{'value_sats': 18000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]
)
fixture28 = {
    'network': 'mainnet',
    'raw_tx': raw_tx28,
    # Prevouts in REVERSE order from inputs
    'prevouts': [
        {'txid': 'bb'*32, 'vout': 1, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'},
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'ee'*20 + '88ac'}
    ]
}
result28 = analyze_transaction(fixture28)
check("ok == true (unordered prevouts)", result28.get('ok') == True, result28)
check("fee_sats == 2000", result28.get('fee_sats') == 2000, result28.get('fee_sats'))


# ─────────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"  RESULTS: {PASS} PASS, {FAIL} FAIL")
print(f"{'='*60}")
if FAIL == 0:
    print("  🎉 ALL TESTS PASSED!")
else:
    print(f"  ⚠️  {FAIL} test(s) failed — fix before submitting!")
sys.exit(0 if FAIL == 0 else 1)
