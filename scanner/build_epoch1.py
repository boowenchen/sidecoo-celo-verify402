"""
Sidecoo Verify402 — Deterministic Celo x402 + ERC-8004 Ecosystem Scanner & Merkle Tree Builder.
Produces canonical JSON findings and domain-separated sorted-pair Merkle proofs matching Verify402Registry.sol:
  leafDigest = keccak256(utf8(canonical_json))
  leaf       = keccak256(0x00 || leafDigest)
  node       = keccak256(0x01 || min(a, b) || max(a, b))
"""
import argparse, json, os, sys
from datetime import datetime, timezone
from pathlib import Path
from eth_utils import keccak

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_EPOCH1_ROOT = '0x1777fe2c78e26ccc83dad225865c616ba02a019bda30f0a6e83ccd56ea88d69c'

FLAG_MISSING_OUTPUT_SCHEMA = 1 << 0
FLAG_HEADER_OVERFLOW_8KB   = 1 << 1
FLAG_EMPTY_OR_NON_JSON_200 = 1 << 2
FLAG_MISSING_REG_BACKREF   = 1 << 3
FLAG_PAYTO_MISMATCH        = 1 << 4
FLAG_LONG_REPLAY_TIMEOUT   = 1 << 5
FLAG_UNREACHABLE_ENDPOINT  = 1 << 6
FLAG_ZERO_SERVICES         = 1 << 7

VERDICT_ALLOW = 1
VERDICT_WARN  = 2
VERDICT_BLOCK = 3

def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

def hash_leaf(digest_bytes: bytes) -> bytes:
    return keccak(b'\x00' + digest_bytes)

def hash_node(a: bytes, b: bytes) -> bytes:
    return keccak(b'\x01' + (a + b if a <= b else b + a))

def build_merkle_tree(digests: list[bytes]):
    if not digests:
        raise ValueError('Cannot build empty Merkle tree')
    leaves = [hash_leaf(d) for d in digests]
    layers = [leaves]
    cur = leaves
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(hash_node(cur[i], cur[i + 1]))
            else:
                nxt.append(cur[i])  # carry odd node up (no duplicate hashing)
        layers.append(nxt)
        cur = nxt
    root = cur[0]
    proofs = []
    for idx in range(len(leaves)):
        proof = []
        pos = idx
        for layer in layers[:-1]:
            sib = pos ^ 1
            if sib < len(layer):
                proof.append('0x' + layer[sib].hex())
            pos //= 2
        proofs.append(proof)
    return '0x' + root.hex(), proofs

def verify_local(root_hex: str, digest_hex: str, proof_hexes: list[str]) -> bool:
    cur = hash_leaf(bytes.fromhex(digest_hex[2:]))
    for p in proof_hexes:
        cur = hash_node(cur, bytes.fromhex(p[2:]))
    return ('0x' + cur.hex()) == root_hex

def main():
    parser = argparse.ArgumentParser(description='Build or verify deterministic Epoch 1 Merkle tree.')
    parser.add_argument('--raw-dir', default=str(REPO_ROOT / 'data' / 'raw'), help='Directory containing raw scan JSONs')
    parser.add_argument('--out', default=str(REPO_ROOT / 'data' / 'epoch-1.json'), help='Output epoch JSON path')
    parser.add_argument('--check', action='store_true', help='Verify Merkle root matches Celo Mainnet Epoch 1 root without modifying files')
    args = parser.parse_args()

    ev_dir = args.raw_dir
    out_path = args.out
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    x402_probe = json.load(open(os.path.join(ev_dir, 'x402_live_probe.json'), encoding='utf-8'))
    x402_disc  = json.load(open(os.path.join(ev_dir, 'x402_discovery.json'), encoding='utf-8'))
    erc_audit  = json.load(open(os.path.join(ev_dir, 'erc8004_109_audit.json'), encoding='utf-8'))

    # Map maxTimeoutSeconds from discovery
    timeout_by_url = {}
    for it in x402_disc.get('items', []):
        u = it.get('resource')
        mx = max([(a.get('maxTimeoutSeconds') or 0) for a in (it.get('accepts') or [])] or [0])
        if u:
            timeout_by_url[u] = mx

    records = []
    # 1. Add all 32 live Celo x402 endpoints
    for r in sorted(x402_probe['results'], key=lambda x: x['url']):
        flags = 0
        if not r.get('has_live_schema'):
            flags |= FLAG_MISSING_OUTPUT_SCHEMA
        if (r.get('header_bytes') or 0) > 8192:
            flags |= FLAG_HEADER_OVERFLOW_8KB
        if r.get('outcome') in ('empty_200', 'unexpected_200'):
            flags |= FLAG_EMPTY_OR_NON_JSON_200
        if r.get('payto_mismatch'):
            flags |= FLAG_PAYTO_MISMATCH
        if timeout_by_url.get(r['url'], 0) > 3600:
            flags |= FLAG_LONG_REPLAY_TIMEOUT
        if r.get('outcome') == 'unreachable' or (r.get('http_status') or 0) >= 500:
            flags |= FLAG_UNREACHABLE_ENDPOINT

        if flags & (FLAG_HEADER_OVERFLOW_8KB | FLAG_PAYTO_MISMATCH | FLAG_EMPTY_OR_NON_JSON_200 | FLAG_UNREACHABLE_ENDPOINT):
            verdict = VERDICT_BLOCK
        elif flags != 0:
            verdict = VERDICT_WARN
        else:
            verdict = VERDICT_ALLOW

        rec = {
            'kind': 'celo_x402_endpoint',
            'chainId': 42220,
            'epochId': 1,
            'target': r['url'],
            'httpStatus': r.get('http_status') or 0,
            'headerBytes': r.get('header_bytes') or 0,
            'hasOutputSchema': bool(r.get('has_live_schema')),
            'maxTimeoutSeconds': timeout_by_url.get(r['url'], 0),
            'payToMismatch': bool(r.get('payto_mismatch')),
            'riskFlags': flags,
            'verdict': verdict,
        }
        records.append(rec)

    # 2. Add all 108 audited Celo ERC-8004 agents
    for a in sorted(erc_audit['agents'], key=lambda x: x['agentId']):
        flags = 0
        st = a.get('status', '')
        if st in ('empty_200', 'non_json_200', 'invalid_data_uri', 'json_not_object'):
            flags |= FLAG_EMPTY_OR_NON_JSON_200
        if st in ('unreachable', 'empty_uri') or st.startswith('http_4') or st.startswith('http_5'):
            flags |= FLAG_UNREACHABLE_ENDPOINT
        if st in ('ok_http', 'ok_inline'):
            if not a.get('has_registration_backref'):
                flags |= FLAG_MISSING_REG_BACKREF
            if (a.get('service_count') or 0) == 0:
                flags |= FLAG_ZERO_SERVICES

        if flags & (FLAG_EMPTY_OR_NON_JSON_200 | FLAG_UNREACHABLE_ENDPOINT):
            verdict = VERDICT_BLOCK
        elif flags != 0:
            verdict = VERDICT_WARN
        else:
            verdict = VERDICT_ALLOW

        rec = {
            'kind': 'celo_erc8004_agent',
            'chainId': 42220,
            'epochId': 1,
            'agentId': a['agentId'],
            'name': a.get('name') or '',
            'owner': a.get('owner') or '',
            'uriStatus': st,
            'hasRegBackref': bool(a.get('has_registration_backref')),
            'serviceCount': a.get('service_count') or 0,
            'x402Support': bool(a.get('x402Support')),
            'riskFlags': flags,
            'verdict': verdict,
        }
        records.append(rec)

    digests = []
    leaves_out = []
    for rec in records:
        cjson = canonical_json(rec)
        dig = keccak(cjson.encode('utf-8'))
        digests.append(dig)
        leaves_out.append({'record': rec, 'digest': '0x' + dig.hex()})

    root, proofs = build_merkle_tree(digests)
    for item, pf in zip(leaves_out, proofs):
        item['proof'] = pf
        assert verify_local(root, item['digest'], pf), 'Local Merkle verification failed!'

    issues_found = sum(1 for r in records if r['riskFlags'] != 0)
    block_cnt = sum(1 for r in records if r['verdict'] == VERDICT_BLOCK)
    warn_cnt  = sum(1 for r in records if r['verdict'] == VERDICT_WARN)
    allow_cnt = sum(1 for r in records if r['verdict'] == VERDICT_ALLOW)

    epoch_doc = {
        'epochId': 1,
        'chainId': 42220,
        'registryContract': '0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44',
        'generatedAtUtc': datetime.now(timezone.utc).isoformat(),
        'merkleSpec': 'leafDigest=keccak256(canonical_json); leaf=keccak256(0x00||leafDigest); node=keccak256(0x01||min(a,b)||max(a,b))',
        'merkleRoot': root,
        'summary': {
            'totalAudited': len(records),
            'x402Endpoints': len(x402_probe['results']),
            'erc8004Agents': len(erc_audit['agents']),
            'issuesFound': issues_found,
            'verdicts': {'ALLOW': allow_cnt, 'WARN': warn_cnt, 'BLOCK': block_cnt},
            'x402Highlights': {
                'missingOutputSchema': sum(1 for r in records if r['kind']=='celo_x402_endpoint' and (r['riskFlags'] & FLAG_MISSING_OUTPUT_SCHEMA)),
                'headerOverflow8KB': sum(1 for r in records if r['kind']=='celo_x402_endpoint' and (r['riskFlags'] & FLAG_HEADER_OVERFLOW_8KB)),
                'longReplayTimeoutGt3600s': sum(1 for r in records if r['kind']=='celo_x402_endpoint' and (r['riskFlags'] & FLAG_LONG_REPLAY_TIMEOUT)),
            },
            'erc8004Highlights': {
                'brokenOrNonJsonUri': sum(1 for r in records if r['kind']=='celo_erc8004_agent' and (r['riskFlags'] & (FLAG_EMPTY_OR_NON_JSON_200 | FLAG_UNREACHABLE_ENDPOINT))),
                'missingRegBackref': sum(1 for r in records if r['kind']=='celo_erc8004_agent' and (r['riskFlags'] & FLAG_MISSING_REG_BACKREF)),
                'zeroDeclaredServices': sum(1 for r in records if r['kind']=='celo_erc8004_agent' and (r['riskFlags'] & FLAG_ZERO_SERVICES)),
            },
        },
        'entries': leaves_out,
    }

    print(f'BUILT EPOCH 1: total={len(records)} issues={issues_found} (ALLOW={allow_cnt} WARN={warn_cnt} BLOCK={block_cnt})')
    print(f'MERKLE ROOT: {root}')
    if args.check:
        assert root == EXPECTED_EPOCH1_ROOT, f'Root mismatch: got {root}, expected {EXPECTED_EPOCH1_ROOT}'
        print('CHECK PASSED: matches Celo Mainnet Epoch 1 root exactly.')
        return

    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(epoch_doc, f, ensure_ascii=False, indent=2)
    print(f'SAVED: {out_path} ({os.path.getsize(out_path):,} bytes)')

if __name__ == '__main__':
    main()
