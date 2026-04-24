#!/usr/bin/env python3
"""
test_web_api.py - Tests for the Chain Lens Web API (server.py)

Tests every endpoint and field requirement from the README:
  GET /api/health
  POST /api/analyze
  POST /api/analyze-block

Run with (server must be running on port 3000):
    python3 tests/test_web_api.py

Or start the server automatically and run:
    bash web.sh &
    sleep 2
    python3 tests/test_web_api.py
"""

import sys
import os
import json
import struct
import urllib.request
import urllib.error
import subprocess
import time

BASE_URL = os.environ.get("WEB_URL", "http://127.0.0.1:3000")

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
            print(f"       got:      {repr(got)}")
        if expected is not None:
            print(f"       expected: {repr(expected)}")
        FAIL += 1


def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def get(path):
    url = BASE_URL + path
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status, json.loads(resp.read())


def post_json(path, payload):
    url = BASE_URL + path
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def post_multipart(path, files):
    """Upload files as multipart/form-data."""
    import uuid
    boundary = uuid.uuid4().hex
    body = b""
    for field, (filename, filedata) in files.items():
        body += f"--{boundary}\r\n".encode()
        body += f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'.encode()
        body += b"Content-Type: application/octet-stream\r\n\r\n"
        body += filedata
        body += b"\r\n"
    body += f"--{boundary}--\r\n".encode()

    url = BASE_URL + path
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# ─── Helpers for building test transactions ───────────────────────────────────

def varint(n):
    if n < 0xfd: return bytes([n])
    elif n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    elif n <= 0xffffffff: return b'\xfe' + struct.pack('<I', n)
    else: return b'\xff' + struct.pack('<Q', n)


def make_legacy_tx(inputs, outputs, version=1, locktime=0):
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
    raw = struct.pack('<I', version)
    raw += b'\x00\x01'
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


# A simple fixture for reuse
SIMPLE_FIXTURE = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}

# ─────────────────────────────────────────────────────────────
# Check server is reachable
# ─────────────────────────────────────────────────────────────
section("0. Server Reachability")
try:
    status, data = get("/api/health")
    check("Server is reachable", True)
except Exception as e:
    check("Server is reachable", False, got=str(e), expected="Server running at " + BASE_URL)
    print(f"\n⛔ Cannot reach server at {BASE_URL}. Start it first with: bash web.sh")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────
# 1. GET /api/health
# ─────────────────────────────────────────────────────────────
section("1. GET /api/health")

status, data = get("/api/health")
check("Status code == 200", status == 200, status)
check("Response is JSON with ok == true", data == {"ok": True}, data)


# ─────────────────────────────────────────────────────────────
# 2. POST /api/analyze — top-level required fields
# ─────────────────────────────────────────────────────────────
section("2. POST /api/analyze — required top-level fields")

status, data = post_json("/api/analyze", SIMPLE_FIXTURE)
check("Status 200", status == 200, status)
check("ok == true", data.get("ok") == True, data.get("ok"))

REQUIRED_FIELDS = [
    "txid", "wtxid", "version", "locktime", "size_bytes", "weight", "vbytes",
    "total_input_sats", "total_output_sats", "fee_sats", "fee_rate_sat_vb",
    "rbf_signaling", "locktime_type", "locktime_value", "segwit",
    "segwit_savings", "vin", "vout", "warnings", "network"
]
for field in REQUIRED_FIELDS:
    check(f"Field '{field}' present", field in data, list(data.keys()))

check("txid is 64-char hex", isinstance(data.get("txid"), str) and len(data["txid"]) == 64, data.get("txid"))
check("fee_sats == 1000", data.get("fee_sats") == 1000, data.get("fee_sats"))
check("segwit == false (legacy tx)", data.get("segwit") == False)
check("segwit_savings == null (legacy)", data.get("segwit_savings") is None, data.get("segwit_savings"))
check("wtxid == null (legacy)", data.get("wtxid") is None, data.get("wtxid"))
check("vin is list with 1 entry", isinstance(data.get("vin"), list) and len(data["vin"]) == 1)
check("vout is list with 1 entry", isinstance(data.get("vout"), list) and len(data["vout"]) == 1)
check("warnings is a list", isinstance(data.get("warnings"), list))
check("locktime_type is string", isinstance(data.get("locktime_type"), str))


# ─────────────────────────────────────────────────────────────
# 3. POST /api/analyze — vin[] field requirements
# ─────────────────────────────────────────────────────────────
section("3. POST /api/analyze — vin[] field requirements")

vin0 = data["vin"][0]
VIN_REQUIRED = ["txid", "vout", "sequence", "script_sig_hex", "script_asm",
                "witness", "script_type", "address", "prevout", "relative_timelock"]
for field in VIN_REQUIRED:
    check(f"vin[0].{field} present", field in vin0, list(vin0.keys()))

check("vin[0].witness == [] (legacy)", vin0.get("witness") == [], vin0.get("witness"))
check("vin[0].prevout.value_sats == 10000", vin0["prevout"]["value_sats"] == 10000)
check("vin[0].prevout.script_pubkey_hex present", "script_pubkey_hex" in vin0["prevout"])
rt = vin0.get("relative_timelock", {})
check("relative_timelock.enabled is bool", isinstance(rt.get("enabled"), bool))


# ─────────────────────────────────────────────────────────────
# 4. POST /api/analyze — vout[] field requirements
# ─────────────────────────────────────────────────────────────
section("4. POST /api/analyze — vout[] field requirements")

vout0 = data["vout"][0]
VOUT_REQUIRED = ["n", "value_sats", "script_pubkey_hex", "script_asm", "script_type", "address"]
for field in VOUT_REQUIRED:
    check(f"vout[0].{field} present", field in vout0, list(vout0.keys()))

check("vout[0].n == 0", vout0.get("n") == 0, vout0.get("n"))
check("vout[0].value_sats == 9000", vout0.get("value_sats") == 9000)


# ─────────────────────────────────────────────────────────────
# 5. POST /api/analyze — SegWit transaction
# ─────────────────────────────────────────────────────────────
section("5. POST /api/analyze — SegWit P2WPKH transaction")

p2wpkh_spk = '0014' + '11'*20
sig_item = 'aa' * 71
pubkey_item = '02' + 'bb' * 32
segwit_fixture = {
    "network": "mainnet",
    "raw_tx": make_segwit_tx(
        inputs=[{'txid': 'cc'*32, 'vout': 0}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'dd'*20 + '88ac'}],
        witnesses=[[sig_item, pubkey_item]]
    ),
    "prevouts": [{"txid": "cc"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": p2wpkh_spk}]
}
status_sw, data_sw = post_json("/api/analyze", segwit_fixture)
check("Status 200", status_sw == 200, status_sw)
check("segwit == true", data_sw.get("segwit") == True, data_sw.get("segwit"))
check("wtxid is not null", data_sw.get("wtxid") is not None)
check("ytxid is 64-char hex", isinstance(data_sw.get("wtxid"), str) and len(data_sw["wtxid"]) == 64)
check("segwit_savings is not null", data_sw.get("segwit_savings") is not None)
ss = data_sw["segwit_savings"]
for f in ["witness_bytes", "non_witness_bytes", "total_bytes", "weight_actual", "weight_if_legacy", "savings_pct"]:
    check(f"segwit_savings.{f} present", f in ss, list(ss.keys()))
check("weight_if_legacy > weight_actual", ss["weight_if_legacy"] > ss["weight_actual"])
check("vin[0].script_type == p2wpkh", data_sw["vin"][0]["script_type"] == "p2wpkh",
      data_sw["vin"][0]["script_type"])
check("vin[0].witness has 2 items (sig + pubkey)", len(data_sw["vin"][0]["witness"]) == 2)
check("vin[0].address starts with bc1", data_sw["vin"][0]["address"] and data_sw["vin"][0]["address"].startswith("bc1"))


# ─────────────────────────────────────────────────────────────
# 6. POST /api/analyze — Script type classification
# ─────────────────────────────────────────────────────────────
section("6. POST /api/analyze — Script type badges on outputs")

multi_out_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[
            {'value_sats': 5000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},  # p2pkh
            {'value_sats': 4000, 'script_pubkey_hex': 'a914' + 'cc'*20 + '87'},       # p2sh
            {'value_sats': 0,    'script_pubkey_hex': '6a04deadbeef'},                # op_return
        ]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "dd"*20 + "88ac"}]
}
status_mo, data_mo = post_json("/api/analyze", multi_out_fixture)
check("Status 200", status_mo == 200)
check("vout[0].script_type == p2pkh", data_mo["vout"][0]["script_type"] == "p2pkh")
check("vout[1].script_type == p2sh", data_mo["vout"][1]["script_type"] == "p2sh")
check("vout[2].script_type == op_return", data_mo["vout"][2]["script_type"] == "op_return")
check("vout[2].op_return_data_hex present", "op_return_data_hex" in data_mo["vout"][2])
check("vout[2].op_return_data_utf8 present", "op_return_data_utf8" in data_mo["vout"][2])
check("vout[2].op_return_protocol present", "op_return_protocol" in data_mo["vout"][2])
check("vout[0].n == 0", data_mo["vout"][0]["n"] == 0)
check("vout[1].n == 1", data_mo["vout"][1]["n"] == 1)
check("vout[2].n == 2", data_mo["vout"][2]["n"] == 2)


# ─────────────────────────────────────────────────────────────
# 7. POST /api/analyze — Warnings
# ─────────────────────────────────────────────────────────────
section("7. POST /api/analyze — Warnings")

# HIGH_FEE (fee_sats > 1,000,000)
high_fee_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[{'value_sats': 100, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 2_000_000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_hf = post_json("/api/analyze", high_fee_fixture)
check("HIGH_FEE warning code present", any(w.get("code") == "HIGH_FEE" for w in data_hf.get("warnings", [])))

# DUST_OUTPUT (output < 546 sats)
dust_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[
            {'value_sats': 100, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'},
            {'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'cc'*20 + '88ac'}
        ]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "dd"*20 + "88ac"}]
}
_, data_dust = post_json("/api/analyze", dust_fixture)
check("DUST_OUTPUT warning code present", any(w.get("code") == "DUST_OUTPUT" for w in data_dust.get("warnings", [])))

# RBF_SIGNALING (sequence = 0xFFFFFFFD)
rbf_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xFFFFFFFD}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_rbf = post_json("/api/analyze", rbf_fixture)
check("RBF_SIGNALING warning code present", any(w.get("code") == "RBF_SIGNALING" for w in data_rbf.get("warnings", [])))
check("rbf_signaling == true", data_rbf.get("rbf_signaling") == True)

# UNKNOWN_OUTPUT_SCRIPT
unk_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': 'deadbeef'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_unk = post_json("/api/analyze", unk_fixture)
check("UNKNOWN_OUTPUT_SCRIPT warning code present",
      any(w.get("code") == "UNKNOWN_OUTPUT_SCRIPT" for w in data_unk.get("warnings", [])))


# ─────────────────────────────────────────────────────────────
# 8. POST /api/analyze — Locktime fields
# ─────────────────────────────────────────────────────────────
section("8. POST /api/analyze — Locktime")

# Block height locktime
bh_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}],
        locktime=800000
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_bh = post_json("/api/analyze", bh_fixture)
check("locktime_type == block_height", data_bh.get("locktime_type") == "block_height", data_bh.get("locktime_type"))
check("locktime_value == 800000", data_bh.get("locktime_value") == 800000)

# Unix timestamp locktime
ts_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 0xfffffffe}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}],
        locktime=1700000000
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_ts = post_json("/api/analyze", ts_fixture)
check("locktime_type == unix_timestamp", data_ts.get("locktime_type") == "unix_timestamp", data_ts.get("locktime_type"))
check("locktime_value == 1700000000", data_ts.get("locktime_value") == 1700000000)

# No locktime
no_lock_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}],
        locktime=0
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_nl = post_json("/api/analyze", no_lock_fixture)
check("locktime_type == none", data_nl.get("locktime_type") == "none", data_nl.get("locktime_type"))


# ─────────────────────────────────────────────────────────────
# 9. POST /api/analyze — Relative timelocks (BIP68)
# ─────────────────────────────────────────────────────────────
section("9. POST /api/analyze — Relative timelocks (BIP68)")

blocks_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': 10}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_bl = post_json("/api/analyze", blocks_fixture)
rt = data_bl["vin"][0]["relative_timelock"]
check("blocks relative timelock: enabled == true", rt.get("enabled") == True)
check("blocks relative timelock: type == blocks", rt.get("type") == "blocks", rt.get("type"))
check("blocks relative timelock: value == 10", rt.get("value") == 10, rt.get("value"))

time_fixture = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0, 'sequence': (1 << 22) | 5}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": [{"txid": "aa"*32, "vout": 0, "value_sats": 10000, "script_pubkey_hex": "76a914" + "cc"*20 + "88ac"}]
}
_, data_tl = post_json("/api/analyze", time_fixture)
rt2 = data_tl["vin"][0]["relative_timelock"]
check("time relative timelock: enabled == true", rt2.get("enabled") == True)
check("time relative timelock: type == time", rt2.get("type") == "time", rt2.get("type"))
check("time relative timelock: value == 2560", rt2.get("value") == 2560, rt2.get("value"))


# ─────────────────────────────────────────────────────────────
# 10. POST /api/analyze — Error handling
# ─────────────────────────────────────────────────────────────
section("10. POST /api/analyze — Error handling (invalid inputs)")

# Invalid JSON body
try:
    req = urllib.request.Request(BASE_URL + "/api/analyze", data=b"NOT JSON",
                                  headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        status_bad, data_bad = resp.status, json.loads(resp.read())
except urllib.error.HTTPError as e:
    status_bad, data_bad = e.code, json.loads(e.read())
check("Invalid JSON: status != 200", status_bad != 200, status_bad)
check("Invalid JSON: ok == false", data_bad.get("ok") == False, data_bad.get("ok"))
check("Invalid JSON: error.code present", "code" in data_bad.get("error", {}))
check("Invalid JSON: error.message present", "message" in data_bad.get("error", {}))
check("Invalid JSON: error.code is non-empty string", isinstance(data_bad.get("error", {}).get("code"), str) and len(data_bad["error"]["code"]) > 0)

# Missing prevout
missing_po = {
    "network": "mainnet",
    "raw_tx": make_legacy_tx(
        inputs=[{'txid': 'aa'*32, 'vout': 0}],
        outputs=[{'value_sats': 9000, 'script_pubkey_hex': '76a914' + 'bb'*20 + '88ac'}]
    ),
    "prevouts": []
}
status_mp, data_mp = post_json("/api/analyze", missing_po)
check("Missing prevout: ok == false", data_mp.get("ok") == False)
check("Missing prevout: error.code present", "code" in data_mp.get("error", {}))


# ─────────────────────────────────────────────────────────────
# 11. POST /api/analyze-block — with real block files
# ─────────────────────────────────────────────────────────────
section("11. POST /api/analyze-block — with real fixtures")

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "blocks")
BLK_PATH = os.path.join(FIXTURES_DIR, "blk04330.dat")
REV_PATH = os.path.join(FIXTURES_DIR, "rev04330.dat")
XOR_PATH = os.path.join(FIXTURES_DIR, "xor.dat")

if not all(os.path.exists(p) for p in [BLK_PATH, REV_PATH, XOR_PATH]):
    print(f"  ⚠️  SKIP: Block fixtures not found at {FIXTURES_DIR}")
    print(f"           (Run setup.sh to decompress them)")
    check("Block files exist", False, got="Missing")
else:
    with open(BLK_PATH, 'rb') as f: blk_data = f.read()
    with open(REV_PATH, 'rb') as f: rev_data = f.read()
    with open(XOR_PATH, 'rb') as f: xor_data = f.read()

    print(f"  Uploading block files ({len(blk_data)//1024//1024}MB)... this may take a minute.")
    status_blk, data_blk = post_multipart("/api/analyze-block", {
        "blk": ("blk04330.dat", blk_data),
        "rev": ("rev04330.dat", rev_data),
        "xor": ("xor.dat", xor_data),
    })
    check("Status 200", status_blk == 200, status_blk)
    check("ok == true", data_blk.get("ok") == True, data_blk.get("ok") if not data_blk.get("ok") else None)

    blocks = data_blk.get("blocks", [])
    check("blocks list non-empty", len(blocks) > 0, len(blocks))

    first = blocks[0] if blocks else {}
    check("first block ok == true", first.get("ok") == True, first.get("error"))
    if first.get("ok"):
        check("block_header present", "block_header" in first)
        check("tx_count present", "tx_count" in first, list(first.keys()))
        check("transactions list present", "transactions" in first)
        check("block_stats present", "block_stats" in first, list(first.keys()))
        check("coinbase info present", "coinbase" in first)

        hdr = first.get("block_header", {})
        for hf in ["version", "prev_block_hash", "merkle_root", "merkle_root_valid", "timestamp", "bits", "nonce", "block_hash"]:
            check(f"block_header.{hf} present", hf in hdr, list(hdr.keys()))

        check("merkle_root_valid == true", hdr.get("merkle_root_valid") == True)
        check("tx_count > 0", first.get("tx_count", 0) > 0, first.get("tx_count"))

        stats = first.get("block_stats", {})
        for sf in ["total_fees_sats", "total_weight", "avg_fee_rate_sat_vb", "script_type_summary"]:
            check(f"block_stats.{sf} present", sf in stats, list(stats.keys()))

        coinbase = first.get("coinbase", {})
        for cf in ["bip34_height", "coinbase_script_hex", "total_output_sats"]:
            check(f"coinbase.{cf} present", cf in coinbase, list(coinbase.keys()))
        check("coinbase.bip34_height > 0", coinbase.get("bip34_height", 0) > 0, coinbase.get("bip34_height"))

        txs = first.get("transactions", [])
        check("transactions list has at least 1 entry", len(txs) > 0)
        if txs:
            tx0 = txs[0]
            for tf in ["txid", "ok", "segwit", "size_bytes", "weight", "vbytes", "fee_sats", "vin", "vout"]:
                check(f"tx[0].{tf} present", tf in tx0, list(tx0.keys()))


# ─────────────────────────────────────────────────────────────
# 12. POST /api/analyze-block — Error: missing files
# ─────────────────────────────────────────────────────────────
section("12. POST /api/analyze-block — Error on missing files")

try:
    req = urllib.request.Request(BASE_URL + "/api/analyze-block", data=b"", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        status_mis, data_mis = resp.status, json.loads(resp.read())
except urllib.error.HTTPError as e:
    status_mis, data_mis = e.code, json.loads(e.read())
check("Missing files: status != 200", status_mis != 200, status_mis)
check("Missing files: ok == false", data_mis.get("ok") == False)
check("Missing files: error.code present", "code" in data_mis.get("error", {}))


# ─────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"  RESULTS: {PASS} passed, {FAIL} failed out of {PASS + FAIL} checks")
print(f"{'='*60}")
sys.exit(0 if FAIL == 0 else 1)
