import os
import sys
import json
import tempfile
from flask import Flask, request, jsonify, send_from_directory

# Add project root to path so we can import our modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cli import analyze_transaction, error_json

app = Flask(__name__, static_folder='static', static_url_path='')

PORT = int(os.environ.get('PORT', 3000))


@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/api/health')
def health():
    return jsonify({'ok': True})


@app.route('/api/analyze', methods=['POST'])
def analyze():
    try:
        fixture = request.get_json(force=True)
        if not fixture:
            return jsonify(error_json('INVALID_JSON', 'Request body must be valid JSON')), 400
        result = analyze_transaction(fixture)
        status = 200 if result.get('ok') else 400
        return jsonify(result), status
    except Exception as e:
        return jsonify(error_json('SERVER_ERROR', str(e))), 500


@app.route('/api/analyze-block', methods=['POST'])
def analyze_block():
    try:
        blk_file = request.files.get('blk')
        rev_file = request.files.get('rev')
        xor_file = request.files.get('xor')

        if not blk_file or not rev_file or not xor_file:
            return jsonify(error_json('MISSING_FILES', 'Must upload blk, rev, and xor files')), 400

        with tempfile.TemporaryDirectory() as tmpdir:
            blk_path = os.path.join(tmpdir, 'blk.dat')
            rev_path = os.path.join(tmpdir, 'rev.dat')
            xor_path = os.path.join(tmpdir, 'xor.dat')

            blk_file.save(blk_path)
            rev_file.save(rev_path)
            xor_file.save(xor_path)

            from block_parser import parse_blocks_from_file
            blocks = parse_blocks_from_file(blk_path, rev_path, xor_path, max_blocks=5)
            
            # Truncate transactions per block to prevent browser Lag/OOM while preserving stats
            for b in blocks:
                if b.get('ok') and 'transactions' in b:
                    b['transactions'] = b['transactions'][:100]

        return jsonify({'ok': True, 'blocks': blocks})
    except Exception as e:
        return jsonify(error_json('BLOCK_PARSE_ERROR', str(e))), 500


if __name__ == '__main__':
    print(f'http://127.0.0.1:{PORT}', flush=True)
    app.run(host='127.0.0.1', port=PORT, debug=False)
