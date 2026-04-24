#!/usr/bin/env python3
"""
block_parser.py - Bitcoin block parser

Parses raw blk*.dat and rev*.dat files from Bitcoin Core.
Handles XOR obfuscation, block headers, undo data (compressed scripts),
merkle root verification, and coinbase BIP34 decoding.

IMPORTANT: Bitcoin Core uses TWO different variable-length integer encodings:
1. CompactSize (used in P2P protocol: tx counts, script lengths, etc.)
2. CVarInt / MSB-base-128 (used in internal storage: amounts, heights in undo data)
"""

import struct
import os
from typing import Dict, Any, List, Tuple, Optional
from helpers import sha256, hash256
from parser import parse_transaction, compute_txid, compute_wtxid, compute_weight_and_size

# Bitcoin network magic bytes (mainnet)
MAINNET_MAGIC = b'\xf9\xbe\xb4\xd9'


def xor_decode(data: bytes, xor_key: bytes) -> bytes:
    """
    XOR-decode data using the given key.
    Key is cycled over the data. If key is all zeros, data is unchanged.
    """
    if not xor_key or all(b == 0 for b in xor_key):
        return data
    
    key_len = len(xor_key)
    result = bytearray(len(data))
    for i in range(len(data)):
        result[i] = data[i] ^ xor_key[i % key_len]
    return bytes(result)


def read_xor_key(xor_path: str) -> bytes:
    """Read the XOR key from xor.dat file."""
    with open(xor_path, 'rb') as f:
        return f.read()


def read_compact_size(data: bytes, offset: int) -> Tuple[int, int]:
    """
    Read a Bitcoin CompactSize (used in P2P protocol).
    This is used for: tx counts, input/output counts, script lengths, etc.
    
    0-252: 1 byte (value itself)
    253: 0xfd + 2 bytes LE
    254: 0xfe + 4 bytes LE
    255: 0xff + 8 bytes LE
    """
    first = data[offset]
    if first < 0xfd:
        return first, offset + 1
    elif first == 0xfd:
        return struct.unpack_from('<H', data, offset + 1)[0], offset + 3
    elif first == 0xfe:
        return struct.unpack_from('<I', data, offset + 1)[0], offset + 5
    else:
        return struct.unpack_from('<Q', data, offset + 1)[0], offset + 9


def read_core_varint(data: bytes, offset: int) -> Tuple[int, int]:
    """
    Read a Bitcoin Core internal VarInt (MSB base-128 encoding).
    This is DIFFERENT from CompactSize!
    Used for: heights, amounts, nCode in undo data.
    
    MSB base-128:
    - High bit of each byte indicates if more bytes follow
    - To ensure uniqueness, 1 is subtracted from all but the last byte
    - Read bytes while MSB set; accumulate as base-128
    """
    n = 0
    while True:
        byte = data[offset]
        offset += 1
        n = (n << 7) | (byte & 0x7f)
        if byte & 0x80:
            n += 1  # +1 for continuation bytes (uniqueness trick)
        else:
            break
    return n, offset


def parse_block_header(data: bytes, offset: int) -> Tuple[Dict[str, Any], int]:
    """
    Parse an 80-byte block header.
    
    Block header format:
    - version (4 bytes, little-endian int32)
    - prev_block_hash (32 bytes, internal byte order)
    - merkle_root (32 bytes, internal byte order)
    - timestamp (4 bytes, little-endian uint32)
    - bits (4 bytes)
    - nonce (4 bytes, little-endian uint32)
    """
    version = struct.unpack_from('<i', data, offset)[0]
    offset += 4
    
    prev_hash_bytes = data[offset:offset + 32]
    offset += 32
    
    merkle_root_bytes = data[offset:offset + 32]
    offset += 32
    
    timestamp = struct.unpack_from('<I', data, offset)[0]
    offset += 4
    
    bits_bytes = data[offset:offset + 4]
    bits_hex = bits_bytes[::-1].hex()  # display as big-endian hex
    offset += 4
    
    nonce = struct.unpack_from('<I', data, offset)[0]
    offset += 4
    
    # Block hash = hash256(80-byte header), displayed in reversed byte order
    header_bytes = data[offset - 80:offset]
    block_hash_bytes = hash256(header_bytes)
    
    header = {
        'version': version,
        'prev_block_hash': prev_hash_bytes[::-1].hex(),
        'merkle_root': merkle_root_bytes[::-1].hex(),
        'timestamp': timestamp,
        'bits': bits_hex,
        'nonce': nonce,
        'block_hash': block_hash_bytes[::-1].hex(),
        '_merkle_root_bytes': merkle_root_bytes,
    }
    
    return header, offset


def parse_raw_transaction(data: bytes, offset: int) -> Tuple[bytes, int]:
    """
    Extract raw transaction bytes from block data starting at offset.
    Returns (raw_tx_bytes, new_offset).
    """
    start = offset
    
    # Version (4 bytes)
    offset += 4
    
    # Check for SegWit marker
    is_segwit = False
    if data[offset] == 0x00 and data[offset + 1] != 0x00:
        is_segwit = True
        offset += 2  # marker + flag
    
    # Input count (CompactSize)
    input_count, offset = read_compact_size(data, offset)
    
    for _ in range(input_count):
        offset += 32  # prev txid
        offset += 4   # prev vout
        script_len, offset = read_compact_size(data, offset)
        offset += script_len
        offset += 4  # sequence
    
    # Output count (CompactSize)
    output_count, offset = read_compact_size(data, offset)
    
    for _ in range(output_count):
        offset += 8  # value
        script_len, offset = read_compact_size(data, offset)
        offset += script_len
    
    # Witness data (if SegWit)
    if is_segwit:
        for _ in range(input_count):
            witness_count, offset = read_compact_size(data, offset)
            for _ in range(witness_count):
                item_len, offset = read_compact_size(data, offset)
                offset += item_len
    
    # Locktime (4 bytes)
    offset += 4
    
    return data[start:offset], offset


def compute_merkle_root(txids: List[bytes]) -> bytes:
    """
    Compute merkle root from a list of txid bytes (in internal byte order).
    
    1. If only one hash, that's the root.
    2. If odd number, duplicate last.
    3. Hash pairs: hash256(left + right)
    4. Repeat until one remains.
    """
    if len(txids) == 0:
        return b'\x00' * 32
    
    level = list(txids)
    
    while len(level) > 1:
        next_level = []
        if len(level) % 2 == 1:
            level.append(level[-1])
        for i in range(0, len(level), 2):
            next_level.append(hash256(level[i] + level[i + 1]))
        level = next_level
    
    return level[0]


def decompress_amount(x: int) -> int:
    """
    Decompress a Bitcoin Core compressed amount.
    From Bitcoin Core's compressor.cpp DecompressAmount()
    """
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = x % 9 + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    while e > 0:
        n *= 10
        e -= 1
    return n


def decompress_script(data: bytes, offset: int) -> Tuple[bytes, int]:
    """
    Decompress a Bitcoin Core compressed script from undo data.
    
    nSize (CVarInt):
    - 0: P2PKH (20 bytes follow) -> OP_DUP OP_HASH160 <20> <hash> OP_EQUALVERIFY OP_CHECKSIG
    - 1: P2SH (20 bytes follow)  -> OP_HASH160 <20> <hash> OP_EQUAL
    - 2,3: Compressed P2PK (32 bytes follow, prefix is nSize)
    - 4,5: Compressed P2PK from uncompressed key (32 bytes follow)
    - >= 6: Raw script, actual length = nSize - 6
    """
    n_size, offset = read_core_varint(data, offset)
    
    if n_size == 0:
        # P2PKH
        pubkey_hash = data[offset:offset + 20]
        offset += 20
        script = bytes([0x76, 0xa9, 0x14]) + pubkey_hash + bytes([0x88, 0xac])
        return script, offset
    
    elif n_size == 1:
        # P2SH
        script_hash = data[offset:offset + 20]
        offset += 20
        script = bytes([0xa9, 0x14]) + script_hash + bytes([0x87])
        return script, offset
    
    elif n_size in (2, 3):
        # Compressed public key P2PK
        pubkey = bytes([n_size]) + data[offset:offset + 32]
        offset += 32
        script = bytes([0x21]) + pubkey + bytes([0xac])
        return script, offset
    
    elif n_size in (4, 5):
        # Uncompressed key stored as compressed P2PK
        prefix = 0x02 if n_size == 4 else 0x03
        pubkey = bytes([prefix]) + data[offset:offset + 32]
        offset += 32
        script = bytes([0x21]) + pubkey + bytes([0xac])
        return script, offset
    
    else:
        # Raw script: length = nSize - 6
        script_len = n_size - 6
        script = data[offset:offset + script_len]
        offset += script_len
        return script, offset


def parse_undo_for_block(rev_data: bytes, rev_offset: int, tx_count: int, 
                          block_txs_input_counts: List[int]) -> Tuple[List[List[Dict]], int]:
    """
    Parse undo data for one block.
    
    CBlockUndo = vector<CTxUndo>  (one per non-coinbase tx)
    CTxUndo = vector<Coin>  (one per input, serialized with TxInUndoFormatter)
    
    Each vector has a CompactSize length prefix.
    
    For each Coin:
      - CVarInt nCode: (nHeight * 2 + fCoinBase)
      - if nHeight > 0: CVarInt dummy (compatibility, always 0)
      - CVarInt compressedAmount
      - Compressed script (CVarInt nSize + data)
    """
    # CompactSize: number of CTxUndo records
    undo_tx_count, rev_offset = read_compact_size(rev_data, rev_offset)
    
    all_prevouts = []
    
    for tx_idx in range(undo_tx_count):
        # Each CTxUndo is a vector<Coin> with its own CompactSize length
        input_count, rev_offset = read_compact_size(rev_data, rev_offset)
        
        prevouts = []
        for _ in range(input_count):
            # nCode = nHeight * 2 + fCoinBase
            n_code, rev_offset = read_core_varint(rev_data, rev_offset)
            n_height = n_code >> 1
            
            # Dummy version (only if height > 0)
            if n_height > 0:
                _dummy, rev_offset = read_core_varint(rev_data, rev_offset)
            
            # Compressed amount
            comp_amount, rev_offset = read_core_varint(rev_data, rev_offset)
            value_sats = decompress_amount(comp_amount)
            
            # Compressed script
            script, rev_offset = decompress_script(rev_data, rev_offset)
            
            prevouts.append({
                'value_sats': value_sats,
                'script_pubkey_hex': script.hex()
            })
        
        all_prevouts.append(prevouts)
    
    return all_prevouts, rev_offset


def decode_bip34_height(script_sig_hex: str) -> int:
    """
    Decode BIP34 block height from coinbase scriptSig.
    First byte = number of bytes for height, following bytes = LE height.
    """
    script = bytes.fromhex(script_sig_hex)
    if len(script) == 0:
        return 0
    
    push_len = script[0]
    if push_len == 0:
        return 0
    
    height_bytes = script[1:1 + push_len]
    height = int.from_bytes(height_bytes, 'little')
    return height


def parse_blocks_from_file(blk_path: str, rev_path: str, xor_path: str, max_blocks: Optional[int] = None) -> List[Dict[str, Any]]:
    """
    Parse all blocks from a blk*.dat file with corresponding undo data.
    
    Blocks in blk*.dat and undo data in rev*.dat may NOT be in the same order.
    We pre-index both files, then match blocks to undo data by tx count.
    """
    # Read files
    with open(blk_path, 'rb') as f:
        blk_data = f.read()
    with open(rev_path, 'rb') as f:
        rev_data = f.read()
    
    xor_key = read_xor_key(xor_path)
    blk_data = xor_decode(blk_data, xor_key)
    rev_data = xor_decode(rev_data, xor_key)
    
    # Lazy imports
    from script_classifier import classify_output_script, classify_input_script, disassemble_script, parse_op_return
    from analyzer import (
        calculate_fee_rate, detect_rbf, analyze_locktime,
        analyze_sequence, calculate_segwit_savings, generate_warnings
    )
    
    # ── Pass 1: Index all rev (undo) records ──
    # Each rev record: magic(4) + size(4) + CBlockUndo data + hash(32)
    rev_records = []  # list of (data_offset, data_size, undo_tx_count)
    rev_offset = 0
    while rev_offset < len(rev_data) - 8:
        if rev_data[rev_offset:rev_offset + 4] != MAINNET_MAGIC:
            break
        rev_offset += 4
        rev_sz = struct.unpack_from('<I', rev_data, rev_offset)[0]
        rev_offset += 4
        data_start = rev_offset
        undo_tc, _ = read_compact_size(rev_data, rev_offset)
        rev_records.append((data_start, rev_sz, undo_tc))
        rev_offset += rev_sz + 32  # skip data + 32-byte checksum hash
    
    # Build lookup: undo_tx_count -> list of rev record indices
    from collections import defaultdict
    rev_by_tc = defaultdict(list)
    for i, (ds, dsz, utc) in enumerate(rev_records):
        rev_by_tc[utc].append(i)
    
    # ── Pass 2: Parse all blocks ──
    blocks = []
    blk_offset = 0
    
    while blk_offset < len(blk_data) - 8:
        if blk_data[blk_offset:blk_offset + 4] != MAINNET_MAGIC:
            break
        blk_offset += 4
        block_size = struct.unpack_from('<I', blk_data, blk_offset)[0]
        blk_offset += 4
        block_end = blk_offset + block_size
        
        if block_end > len(blk_data):
            break
        
        try:
            # Parse header
            header, offset = parse_block_header(blk_data, blk_offset)
            tx_count, offset = read_compact_size(blk_data, offset)
            
            # Parse all transactions
            raw_txs = []
            parsed_txs = []
            input_counts = []
            for _ in range(tx_count):
                raw_tx, offset = parse_raw_transaction(blk_data, offset)
                raw_txs.append(raw_tx)
                parsed = parse_transaction(raw_tx.hex())
                parsed_txs.append(parsed)
                input_counts.append(len(parsed['inputs']))
            
            # Match to undo data by tx count
            expected_undo_tc = tx_count - 1
            rev_candidates = rev_by_tc.get(expected_undo_tc, [])
            
            if not rev_candidates:
                blocks.append({
                    'ok': False,
                    'error': {
                        'code': 'UNDO_NOT_FOUND',
                        'message': f'No undo data found for tx_count={tx_count}'
                    }
                })
                blk_offset = block_end
                continue
            
            # Use first available candidate, remove it from pool
            rev_idx = rev_candidates.pop(0)
            rev_start, rev_sz, _ = rev_records[rev_idx]
            
            # Parse undo data from the matched record
            undo_prevouts, _ = parse_undo_for_block(
                rev_data, rev_start, tx_count, input_counts
            )
            
            # Analyze all transactions
            transactions = []
            txid_bytes_list = []
            total_fees = 0
            total_weight = 0
            total_vbytes = 0
            script_type_summary = {}
            
            for tx_idx in range(tx_count):
                parsed = parsed_txs[tx_idx]
                txid = compute_txid(parsed)
                wtxid = compute_wtxid(parsed) if parsed['is_segwit'] else None
                metrics = compute_weight_and_size(parsed)
                
                txid_bytes = bytes.fromhex(txid)[::-1]
                txid_bytes_list.append(txid_bytes)
                
                is_coinbase = (tx_idx == 0)
                
                vin = []
                total_input_sats = 0
                
                for inp_idx, inp in enumerate(parsed['inputs']):
                    if is_coinbase:
                        vin_entry = {
                            'txid': inp['txid'],
                            'vout': inp['vout'],
                            'sequence': inp['sequence'],
                            'script_sig_hex': inp['script_sig_hex'],
                            'script_asm': '',
                            'witness': parsed['witness_data'][inp_idx],
                            'script_type': 'coinbase',
                            'address': None,
                            'prevout': None,
                            'relative_timelock': {'enabled': False}
                        }
                    else:
                        prevout = undo_prevouts[tx_idx - 1][inp_idx]
                        total_input_sats += prevout['value_sats']
                        vin_entry = {
                            'txid': inp['txid'],
                            'vout': inp['vout'],
                            'sequence': inp['sequence'],
                            'script_sig_hex': '',
                            'script_asm': '',
                            'witness': [],
                            'script_type': 'unknown',
                            'address': None,
                            'prevout': {
                                'value_sats': prevout['value_sats'],
                                'script_pubkey_hex': prevout['script_pubkey_hex']
                            },
                            'relative_timelock': {'enabled': False}
                        }
                    vin.append(vin_entry)
                
                total_output_sats = 0
                vout = []
                for out in parsed['outputs']:
                    total_output_sats += out['value_sats']
                    script_type, address = classify_output_script(out['script_pubkey_hex'])
                    script_type_summary[script_type] = script_type_summary.get(script_type, 0) + 1
                    vout_entry = {
                        'n': out['n'],
                        'value_sats': out['value_sats'],
                        'script_pubkey_hex': out['script_pubkey_hex'],
                        'script_asm': '',
                        'script_type': script_type,
                        'address': address
                    }
                    if script_type == 'op_return':
                        op_return_data = parse_op_return(out['script_pubkey_hex'])
                        vout_entry.update(op_return_data)
                    vout.append(vout_entry)
                
                if is_coinbase:
                    fee_sats = 0
                    fee_rate = 0.0
                else:
                    fee_sats = max(0, total_input_sats - total_output_sats)
                    fee_rate = calculate_fee_rate(fee_sats, metrics['vbytes'])
                    total_fees += fee_sats
                total_weight += metrics['weight']
                total_vbytes += metrics['vbytes']
                
                tx_report = {
                    'ok': True,
                    'network': 'mainnet',
                    'segwit': parsed['is_segwit'],
                    'txid': txid,
                    'wtxid': wtxid,
                    'version': parsed['version'],
                    'locktime': parsed['locktime'],
                    'size_bytes': metrics['size_bytes'],
                    'weight': metrics['weight'],
                    'vbytes': metrics['vbytes'],
                    'total_input_sats': total_input_sats if not is_coinbase else 0,
                    'total_output_sats': total_output_sats,
                    'fee_sats': fee_sats,
                    'fee_rate_sat_vb': fee_rate,
                    'rbf_signaling': False,
                    'locktime_type': 'none',
                    'locktime_value': 0,
                    'segwit_savings': None,
                    'vin': vin,
                    'vout': vout,
                    'warnings': []
                }
                transactions.append(tx_report)
            
            # Compute and verify merkle root
            computed_merkle = compute_merkle_root(txid_bytes_list)
            merkle_valid = (computed_merkle == header['_merkle_root_bytes'])
            
            if not merkle_valid:
                blocks.append({
                    'ok': False,
                    'error': {
                        'code': 'MERKLE_MISMATCH',
                        'message': 'Computed merkle root does not match header'
                    }
                })
                blk_offset = block_end
                continue
            
            header['merkle_root_valid'] = merkle_valid
            
            coinbase_tx = transactions[0]
            coinbase_script_hex = parsed_txs[0]['inputs'][0]['script_sig_hex']
            bip34_height = decode_bip34_height(coinbase_script_hex)
            
            coinbase_info = {
                'bip34_height': bip34_height,
                'coinbase_script_hex': coinbase_script_hex,
                'total_output_sats': coinbase_tx['total_output_sats']
            }
            
            avg_fee_rate = round(total_fees / total_vbytes, 2) if total_vbytes > 0 else 0.0
            
            clean_header = {k: v for k, v in header.items() if not k.startswith('_')}
            
            block_report = {
                'ok': True,
                'mode': 'block',
                'block_header': clean_header,
                'tx_count': tx_count,
                'coinbase': coinbase_info,
                'transactions': transactions,
                'block_stats': {
                    'total_fees_sats': total_fees,
                    'total_weight': total_weight,
                    'avg_fee_rate_sat_vb': avg_fee_rate,
                    'script_type_summary': script_type_summary
                }
            }
            
            blocks.append(block_report)
            break
        
        except Exception as e:
            blocks.append({
                'ok': False,
                'error': {
                    'code': 'BLOCK_PARSE_ERROR',
                    'message': str(e)
                }
            })
        
        blk_offset = block_end
    
    return blocks
