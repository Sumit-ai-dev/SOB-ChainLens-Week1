#!/usr/bin/env python3
"""
test_timelocks_scripts.py — Mentor-requested checks
Covers: Taproot keypath/scriptpath, P2SH-P2WPKH, P2WSH, P2SH-P2WSH, P2WPKH
        Absolute timelock (none/block_height/unix_timestamp/boundary)
        Relative timelock BIP68 (blocks, time-based, disabled, 0xffffffff, 0xfffffffe)
        RBF (single, mixed, boundary values)

Run with: python3 tests/test_timelocks_scripts.py
"""
import sys, struct, hashlib
sys.path.insert(0, '.')
from cli import analyze_transaction

PASS = 0
FAIL = 0

def check(label, cond, got=None):
    global PASS, FAIL
    if cond:
        print(f'  ✅ PASS: {label}')
        PASS += 1
    else:
        print(f'  ❌ FAIL: {label}', repr(got) if got is not None else '')
        FAIL += 1

def section(title):
    print(f'\n{"="*60}\n  {title}\n{"="*60}')

def varint(n):
    if n < 0xfd: return bytes([n])
    elif n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)

def make_legacy(inputs, outputs, version=1, locktime=0):
    raw = struct.pack('<I', version) + varint(len(inputs))
    for i in inputs:
        raw += bytes.fromhex(i['txid'])[::-1] + struct.pack('<I', i['vout'])
        ss = bytes.fromhex(i.get('script_sig', ''))
        raw += varint(len(ss)) + ss + struct.pack('<I', i.get('sequence', 0xffffffff))
    raw += varint(len(outputs))
    for o in outputs:
        raw += struct.pack('<Q', o['value_sats'])
        spk = bytes.fromhex(o['script_pubkey_hex'])
        raw += varint(len(spk)) + spk
    raw += struct.pack('<I', locktime)
    return raw.hex()

def make_sw(inputs, outputs, witnesses, version=2, locktime=0):
    raw = struct.pack('<I', version) + b'\x00\x01' + varint(len(inputs))
    for i in inputs:
        raw += bytes.fromhex(i['txid'])[::-1] + struct.pack('<I', i['vout'])
        ss = bytes.fromhex(i.get('script_sig', ''))
        raw += varint(len(ss)) + ss + struct.pack('<I', i.get('sequence', 0xffffffff))
    raw += varint(len(outputs))
    for o in outputs:
        raw += struct.pack('<Q', o['value_sats'])
        spk = bytes.fromhex(o['script_pubkey_hex'])
        raw += varint(len(spk)) + spk
    for wit in witnesses:
        raw += varint(len(wit))
        for item in wit:
            b = bytes.fromhex(item)
            raw += varint(len(b)) + b
    raw += struct.pack('<I', locktime)
    return raw.hex()

BASIC_OUT = [{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
BASIC_PO   = [{'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}]

# ─────────────────────────────────────────────────────────────
# SCRIPT TYPES
# ─────────────────────────────────────────────────────────────

section("1. Taproot Keypath (1 witness item = 64-byte Schnorr sig)")
taproot_spk = '5120' + 'aa'*32
raw = make_sw(
    [{'txid': 'cc'*32, 'vout': 0}],
    [{'value_sats': 9000, 'script_pubkey_hex': '76a914'+'dd'*20+'88ac'}],
    [['bb'*64]]
)
r = analyze_transaction({'network': 'mainnet', 'raw_tx': raw,
    'prevouts': [{'txid': 'cc'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': taproot_spk}]})
check('ok==true', r.get('ok'))
check('segwit==true', r.get('segwit'))
check('script_type == p2tr_keypath', r['vin'][0]['script_type'] == 'p2tr_keypath', r['vin'][0]['script_type'])
check('address starts with bc1p', r['vin'][0].get('address', '').startswith('bc1p'), r['vin'][0].get('address'))
check('wtxid != None', r.get('wtxid') is not None)
check('fee_sats == 1000', r.get('fee_sats') == 1000)


section("2. Taproot Scriptpath (control block starts with 0xc0)")
control_block = 'c0' + 'dd'*32
raw2 = make_sw(
    [{'txid': '11'*32, 'vout': 0}],
    [{'value_sats': 8000, 'script_pubkey_hex': '76a914'+'22'*20+'88ac'}],
    [['ff'*64, 'ee'*10, control_block]]
)
r2 = analyze_transaction({'network': 'mainnet', 'raw_tx': raw2,
    'prevouts': [{'txid': '11'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': taproot_spk}]})
check('ok==true', r2.get('ok'))
check('script_type == p2tr_scriptpath', r2['vin'][0]['script_type'] == 'p2tr_scriptpath', r2['vin'][0]['script_type'])


section("3. P2SH-P2WPKH (Nested SegWit)")
pubkey_hash = '11'*20
redeem_script = '0014' + pubkey_hash
rs_bytes = bytes.fromhex(redeem_script)
rs_hash = hashlib.new('ripemd160', hashlib.sha256(rs_bytes).digest()).digest().hex()
p2sh_spk = 'a914' + rs_hash + '87'
script_sig = f'{len(rs_bytes):02x}' + redeem_script
raw3 = make_sw(
    [{'txid': '33'*32, 'vout': 0, 'script_sig': script_sig}],
    [{'value_sats': 9000, 'script_pubkey_hex': '76a914'+'44'*20+'88ac'}],
    [['aa'*71, '02'+'bb'*32]]
)
r3 = analyze_transaction({'network': 'mainnet', 'raw_tx': raw3,
    'prevouts': [{'txid': '33'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2sh_spk}]})
check('ok==true', r3.get('ok'))
check('script_type == p2sh-p2wpkh', r3['vin'][0]['script_type'] == 'p2sh-p2wpkh', r3['vin'][0]['script_type'])
check('address starts with bc1 (inner P2WPKH addr)', r3['vin'][0].get('address', '').startswith('bc1'), r3['vin'][0].get('address'))


section("4. P2WSH (native SegWit multisig 2-of-2)")
pk1 = bytes.fromhex('02' + 'aa'*32)
pk2 = bytes.fromhex('03' + 'bb'*32)
ws_bytes = bytes([0x52, len(pk1)]) + pk1 + bytes([len(pk2)]) + pk2 + bytes([0x52, 0xae])
ws_hash = hashlib.sha256(ws_bytes).digest().hex()
p2wsh_spk = '0020' + ws_hash
raw4 = make_sw(
    [{'txid': '55'*32, 'vout': 0}],
    [{'value_sats': 8000, 'script_pubkey_hex': '76a914'+'66'*20+'88ac'}],
    [['', 'aa'*71, 'bb'*71, ws_bytes.hex()]]
)
r4 = analyze_transaction({'network': 'mainnet', 'raw_tx': raw4,
    'prevouts': [{'txid': '55'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2wsh_spk}]})
check('ok==true', r4.get('ok'))
check('script_type == p2wsh', r4['vin'][0]['script_type'] == 'p2wsh', r4['vin'][0]['script_type'])
check('witness_script_asm present', 'witness_script_asm' in r4['vin'][0])
check('address starts with bc1q', r4['vin'][0].get('address', '').startswith('bc1q'), r4['vin'][0].get('address'))


section("5. P2SH-P2WSH (Nested SegWit multisig)")
p2wsh_bytes = bytes.fromhex(p2wsh_spk)
p2wsh_hash = hashlib.new('ripemd160', hashlib.sha256(p2wsh_bytes).digest()).digest().hex()
p2sh_of_p2wsh = 'a914' + p2wsh_hash + '87'
ss5 = f'{len(p2wsh_bytes):02x}' + p2wsh_spk
raw5 = make_sw(
    [{'txid': '77'*32, 'vout': 0, 'script_sig': ss5}],
    [{'value_sats': 8000, 'script_pubkey_hex': '76a914'+'88'*20+'88ac'}],
    [['', 'aa'*71, ws_bytes.hex()]]
)
r5 = analyze_transaction({'network': 'mainnet', 'raw_tx': raw5,
    'prevouts': [{'txid': '77'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2sh_of_p2wsh}]})
check('ok==true', r5.get('ok'))
check('script_type == p2sh-p2wsh', r5['vin'][0]['script_type'] == 'p2sh-p2wsh', r5['vin'][0]['script_type'])
check('witness_script_asm present', 'witness_script_asm' in r5['vin'][0])

section("6. P2WPKH (native SegWit)")
p2wpkh_spk = '0014' + '11'*20
raw6 = make_sw(
    [{'txid': '99'*32, 'vout': 0}],
    [{'value_sats': 9000, 'script_pubkey_hex': '76a914'+'aa'*20+'88ac'}],
    [['aa'*71, '02'+'bb'*32]]
)
r6 = analyze_transaction({'network': 'mainnet', 'raw_tx': raw6,
    'prevouts': [{'txid': '99'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': p2wpkh_spk}]})
check('ok==true', r6.get('ok'))
check('script_type == p2wpkh', r6['vin'][0]['script_type'] == 'p2wpkh', r6['vin'][0]['script_type'])
check('address starts with bc1q', r6['vin'][0].get('address', '').startswith('bc1q'), r6['vin'][0].get('address'))


# ─────────────────────────────────────────────────────────────
# ABSOLUTE TIMELOCKS
# ─────────────────────────────────────────────────────────────

section("7. Absolute locktime = 0 → none")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0}], BASIC_OUT, locktime=0), 'prevouts': BASIC_PO})
check('locktime_type == none', r.get('locktime_type') == 'none', r.get('locktime_type'))
check('locktime_value == 0', r.get('locktime_value') == 0)

section("8. Absolute locktime = 800000 → block_height")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}], BASIC_OUT, locktime=800000), 'prevouts': BASIC_PO})
check('locktime_type == block_height', r.get('locktime_type') == 'block_height', r.get('locktime_type'))
check('locktime_value == 800000', r.get('locktime_value') == 800000)

section("9. Absolute locktime = 1700000000 → unix_timestamp")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}], BASIC_OUT, locktime=1700000000), 'prevouts': BASIC_PO})
check('locktime_type == unix_timestamp', r.get('locktime_type') == 'unix_timestamp', r.get('locktime_type'))
check('locktime_value == 1700000000', r.get('locktime_value') == 1700000000)

section("10. Absolute locktime boundary: 500_000_000 → unix_timestamp")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}], BASIC_OUT, locktime=500000000), 'prevouts': BASIC_PO})
check('locktime=500000000 → unix_timestamp', r.get('locktime_type') == 'unix_timestamp', r.get('locktime_type'))

section("11. Absolute locktime boundary: 499_999_999 → block_height")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}], BASIC_OUT, locktime=499999999), 'prevouts': BASIC_PO})
check('locktime=499999999 → block_height', r.get('locktime_type') == 'block_height', r.get('locktime_type'))

# ─────────────────────────────────────────────────────────────
# RELATIVE TIMELOCKS (BIP68)
# ─────────────────────────────────────────────────────────────

section("12. BIP68: sequence=10 → blocks, value=10")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 10}], BASIC_OUT), 'prevouts': BASIC_PO})
rt = r['vin'][0]['relative_timelock']
check('enabled == True', rt.get('enabled') == True)
check('type == blocks', rt.get('type') == 'blocks', rt.get('type'))
check('value == 10', rt.get('value') == 10)

section("13. BIP68: time-based (bit 22 set), 5 units → 2560 seconds")
seq_time = (1 << 22) | 5
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': seq_time}], BASIC_OUT), 'prevouts': BASIC_PO})
rt = r['vin'][0]['relative_timelock']
check('enabled == True', rt.get('enabled') == True)
check('type == time', rt.get('type') == 'time', rt.get('type'))
check('value == 2560 (5 * 512)', rt.get('value') == 2560, rt.get('value'))

section("14. BIP68: bit 31 set → disabled")
seq_disabled = 0x80000000 | 100
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': seq_disabled}], BASIC_OUT), 'prevouts': BASIC_PO})
rt = r['vin'][0]['relative_timelock']
check('enabled == False', rt.get('enabled') == False, rt.get('enabled'))

section("15. BIP68: sequence=0xffffffff → disabled")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}], BASIC_OUT), 'prevouts': BASIC_PO})
rt = r['vin'][0]['relative_timelock']
check('seq=0xffffffff → enabled=False', rt.get('enabled') == False, rt.get('enabled'))

# ─────────────────────────────────────────────────────────────
# RBF SIGNALING
# ─────────────────────────────────────────────────────────────

section("16. RBF: sequence=0xFFFFFFFD → rbf=True")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xFFFFFFFD}], BASIC_OUT), 'prevouts': BASIC_PO})
check('rbf_signaling == True', r.get('rbf_signaling') == True)
check('RBF_SIGNALING warning present', any(w.get('code') == 'RBF_SIGNALING' for w in r.get('warnings', [])))

section("17. RBF: sequence=0xFFFFFFFE → rbf=False")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}], BASIC_OUT), 'prevouts': BASIC_PO})
check('seq=0xFFFFFFFE → rbf=False', r.get('rbf_signaling') == False, r.get('rbf_signaling'))

section("18. RBF: sequence=0xFFFFFFFF → rbf=False")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}], BASIC_OUT), 'prevouts': BASIC_PO})
check('seq=0xFFFFFFFF → rbf=False', r.get('rbf_signaling') == False, r.get('rbf_signaling'))

section("19. RBF: mixed inputs (one signals, one doesn't) → rbf=True")
r = analyze_transaction({
    'network': 'mainnet',
    'raw_tx': make_legacy(
        [{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xffffffff}, {'txid': 'bb'*32, 'vout': 0, 'sequence': 0xFFFFFFFD}],
        [{'value_sats': 18000, 'script_pubkey_hex': '76a914'+'cc'*20+'88ac'}]
    ),
    'prevouts': [
        {'txid': 'aa'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914'+'dd'*20+'88ac'},
        {'txid': 'bb'*32, 'vout': 0, 'value_sats': 10000, 'script_pubkey_hex': '76a914'+'ee'*20+'88ac'},
    ]
})
check('mixed: one RBF input → rbf=True', r.get('rbf_signaling') == True)
check('RBF_SIGNALING warning present', any(w.get('code') == 'RBF_SIGNALING' for w in r.get('warnings', [])))

section("20. RBF: sequence=0 (min) → signals RBF")
r = analyze_transaction({'network': 'mainnet', 'raw_tx': make_legacy([{'txid': 'aa'*32, 'vout': 0, 'sequence': 0}], BASIC_OUT), 'prevouts': BASIC_PO})
check('seq=0 → rbf=True', r.get('rbf_signaling') == True, r.get('rbf_signaling'))

# ─────────────────────────────────────────────────────────────
print(f'\n{"="*60}')
print(f'  RESULTS: {PASS} passed, {FAIL} failed out of {PASS+FAIL} checks')
print(f'{"="*60}')
sys.exit(0 if FAIL == 0 else 1)
