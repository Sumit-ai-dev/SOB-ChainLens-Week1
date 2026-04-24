from typing import Dict, Any, List, Optional


def calculate_fees(inputs: List[Dict], outputs: List[Dict], prevouts: List[Dict]) -> Dict[str, Any]:
    total_output = sum(out['value_sats'] for out in outputs)
    total_input = 0
    for inp in inputs:
        po = next((p for p in prevouts if p['txid'] == inp['txid'] and p['vout'] == inp['vout']), None)
        if po is None:
            raise ValueError(f"Missing prevout for {inp['txid']}:{inp['vout']}")
        total_input += po['value_sats']
    fee = total_input - total_output
    if fee < 0:
        raise ValueError("Negative fee: outputs exceed inputs")
    return {'total_input_sats': total_input, 'total_output_sats': total_output, 'fee_sats': fee}


def calculate_fee_rate(fee_sats: int, vbytes: int) -> float:
    return 0.0 if vbytes == 0 else round(fee_sats / vbytes, 2)


def detect_rbf(inputs: List[Dict]) -> bool:
    """BIP125: RBF if any input has sequence < 0xfffffffe."""
    return any(inp['sequence'] < 0xfffffffe for inp in inputs)


def analyze_locktime(locktime: int) -> Dict[str, Any]:
    if locktime == 0:
        lt = 'none'
    elif locktime < 500_000_000:
        lt = 'block_height'
    else:
        lt = 'unix_timestamp'
    return {'locktime_type': lt, 'locktime_value': locktime}


def analyze_sequence(sequence: int) -> Dict[str, Any]:
    """BIP68 relative timelock decoding."""
    if sequence & (1 << 31):
        return {'enabled': False}
    value = sequence & 0xffff
    if sequence & (1 << 22):
        return {'enabled': True, 'type': 'time', 'value': value * 512}
    return {'enabled': True, 'type': 'blocks', 'value': value}


def calculate_segwit_savings(is_segwit: bool, weight: int, non_witness_bytes: int,
                              size_bytes: int, witness_bytes: int) -> Optional[Dict[str, Any]]:
    if not is_segwit:
        return None
    witness_data_bytes = witness_bytes - 2
    weight_if_legacy = (non_witness_bytes + witness_data_bytes) * 4
    savings_pct = round(((weight_if_legacy - weight) / weight_if_legacy) * 100, 2) if weight_if_legacy > 0 else 0.0
    return {
        'witness_bytes': witness_bytes,
        'non_witness_bytes': non_witness_bytes,
        'total_bytes': size_bytes,
        'weight_actual': weight,
        'weight_if_legacy': weight_if_legacy,
        'savings_pct': savings_pct
    }


def generate_warnings(fee_sats: int, fee_rate: float, outputs: List[Dict], rbf_signaling: bool) -> List[Dict]:
    warnings = []
    if fee_sats > 1_000_000 or fee_rate > 200:
        warnings.append({'code': 'HIGH_FEE'})
    if any(o.get('script_type') != 'op_return' and o['value_sats'] < 546 for o in outputs):
        warnings.append({'code': 'DUST_OUTPUT'})
    if any(o.get('script_type') == 'unknown' for o in outputs):
        warnings.append({'code': 'UNKNOWN_OUTPUT_SCRIPT'})
    if rbf_signaling:
        warnings.append({'code': 'RBF_SIGNALING'})
    return warnings
