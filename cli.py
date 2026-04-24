import sys
import json
import os
from typing import Dict, Any

from parser import parse_transaction, compute_txid, compute_wtxid, compute_weight_and_size
from script_classifier import classify_output_script, classify_input_script, disassemble_script, parse_op_return
from analyzer import (
    calculate_fees, calculate_fee_rate, detect_rbf, analyze_locktime,
    analyze_sequence, calculate_segwit_savings, generate_warnings
)


def error_json(code: str, message: str) -> Dict[str, Any]:
    return {'ok': False, 'error': {'code': code, 'message': message}}


def analyze_transaction(fixture_data: Dict[str, Any]) -> Dict[str, Any]:
    try:
        network = fixture_data.get('network', 'mainnet')
        raw_tx = fixture_data['raw_tx']
        prevouts = fixture_data['prevouts']

        # Validate prevouts
        seen = set()
        for po in prevouts:
            key = (po['txid'], po['vout'])
            if key in seen:
                raise ValueError(f"Duplicate prevout: {po['txid']}:{po['vout']}")
            seen.add(key)

        parsed = parse_transaction(raw_tx)

        if not parsed['outputs']:
            raise ValueError('Transaction has zero outputs — invalid per Bitcoin protocol')

        input_outpoints = {(inp['txid'], inp['vout']) for inp in parsed['inputs']}
        for po in prevouts:
            key = (po['txid'], po['vout'])
            if key not in input_outpoints:
                raise ValueError(f"Prevout does not match any input: {po['txid']}:{po['vout']}")

        txid = compute_txid(parsed)
        wtxid = compute_wtxid(parsed)
        metrics = compute_weight_and_size(parsed)
        fee_info = calculate_fees(parsed['inputs'], parsed['outputs'], prevouts)
        fee_rate = calculate_fee_rate(fee_info['fee_sats'], metrics['vbytes'])
        rbf_signaling = detect_rbf(parsed['inputs'])
        locktime_info = analyze_locktime(parsed['locktime'])

        vin = []
        for idx, inp in enumerate(parsed['inputs']):
            po = next((p for p in prevouts if p['txid'] == inp['txid'] and p['vout'] == inp['vout']), None)
            if po is None:
                raise ValueError(f"Missing prevout for input {inp['txid']}:{inp['vout']}")

            witness = parsed['witness_data'][idx]
            script_type, address = classify_input_script(
                inp['script_sig_hex'], witness, po['script_pubkey_hex']
            )

            entry = {
                'txid': inp['txid'],
                'vout': inp['vout'],
                'sequence': inp['sequence'],
                'script_sig_hex': inp['script_sig_hex'],
                'script_asm': disassemble_script(inp['script_sig_hex']),
                'witness': witness,
                'script_type': script_type,
                'address': address,
                'prevout': {'value_sats': po['value_sats'], 'script_pubkey_hex': po['script_pubkey_hex']},
                'relative_timelock': analyze_sequence(inp['sequence'])
            }

            if script_type in ('p2wsh', 'p2sh-p2wsh') and witness:
                entry['witness_script_asm'] = disassemble_script(witness[-1])

            vin.append(entry)

        vout = []
        for out in parsed['outputs']:
            script_type, address = classify_output_script(out['script_pubkey_hex'])
            entry = {
                'n': out['n'],
                'value_sats': out['value_sats'],
                'script_pubkey_hex': out['script_pubkey_hex'],
                'script_asm': disassemble_script(out['script_pubkey_hex']),
                'script_type': script_type,
                'address': address
            }
            if script_type == 'op_return':
                entry.update(parse_op_return(out['script_pubkey_hex']))
            vout.append(entry)

        segwit_savings = calculate_segwit_savings(
            parsed['is_segwit'], metrics['weight'],
            metrics['non_witness_bytes'], metrics['size_bytes'], metrics['witness_bytes']
        )
        warnings = generate_warnings(fee_info['fee_sats'], fee_rate, vout, rbf_signaling)

        return {
            'ok': True,
            'network': network,
            'segwit': parsed['is_segwit'],
            'txid': txid,
            'wtxid': wtxid,
            'version': parsed['version'],
            'locktime': parsed['locktime'],
            'size_bytes': metrics['size_bytes'],
            'weight': metrics['weight'],
            'vbytes': metrics['vbytes'],
            'total_input_sats': fee_info['total_input_sats'],
            'total_output_sats': fee_info['total_output_sats'],
            'fee_sats': fee_info['fee_sats'],
            'fee_rate_sat_vb': fee_rate,
            'rbf_signaling': rbf_signaling,
            'locktime_type': locktime_info['locktime_type'],
            'locktime_value': locktime_info['locktime_value'],
            'segwit_savings': segwit_savings,
            'vin': vin,
            'vout': vout,
            'warnings': warnings
        }

    except Exception as e:
        return error_json('PARSE_ERROR', str(e))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--block':
        if len(sys.argv) < 5:
            print(json.dumps(error_json('INVALID_ARGS', 'Usage: cli.py --block <blk.dat> <rev.dat> <xor.dat>')), file=sys.stderr)
            sys.exit(1)

        blk_path, rev_path, xor_path = sys.argv[2], sys.argv[3], sys.argv[4]
        try:
            from block_parser import parse_blocks_from_file
            blocks = parse_blocks_from_file(blk_path, rev_path, xor_path)
            os.makedirs('out', exist_ok=True)
            has_error = False
            for block in blocks:
                if not block.get('ok', False):
                    print(json.dumps(block), file=sys.stderr)
                    has_error = True
                    continue
                block_hash = block['block_header']['block_hash']
                out_path = os.path.join('out', f'{block_hash}.json')
                with open(out_path, 'wb') as f:
                    f.write(json.dumps(block, separators=(',', ':')).encode())
            sys.exit(1 if has_error else 0)
        except Exception as e:
            print(json.dumps(error_json('BLOCK_PARSE_ERROR', str(e))), file=sys.stderr)
            sys.exit(1)

    if len(sys.argv) < 2:
        print(json.dumps(error_json('INVALID_ARGS', 'Usage: cli.py <fixture.json>')), file=sys.stderr)
        sys.exit(1)

    try:
        with open(sys.argv[1]) as f:
            fixture_data = json.load(f)
    except FileNotFoundError:
        print(json.dumps(error_json('FILE_NOT_FOUND', f'File not found: {sys.argv[1]}')), file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(json.dumps(error_json('INVALID_JSON', str(e))), file=sys.stderr)
        sys.exit(1)

    report = analyze_transaction(fixture_data)
    if not report.get('ok', False):
        print(json.dumps(report), file=sys.stderr)
        sys.exit(1)

    os.makedirs('out', exist_ok=True)
    out_path = os.path.join('out', f"{report['txid']}.json")
    with open(out_path, 'w') as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    sys.exit(0)


if __name__ == '__main__':
    main()
