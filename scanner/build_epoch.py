"""
Sidecoo Verify402 — Deterministic Epoch 2+ Merkle Tree Builder (On-Chain Decodable Leaves).

Epoch 2+ continues anchoring roots on Verify402Registry (0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44),
using ABI-encoded leaf digests so downstream contracts (e.g. Verify402EscrowGuard.sol) can recompute
and verify targetHash, verdict, riskFlags, chainId, and epochId directly on-chain:

  LEAF_SCHEMA_V2 = keccak256("verify402.finding.v2")
  evidenceHash   = keccak256(utf8(canonical_json(record)))
  leafDigest     = keccak256(abi.encode(
                      LEAF_SCHEMA_V2,
                      kindId,        # uint8: 1 = x402 endpoint, 2 = ERC-8004 agent
                      chainId,       # uint256: 42220
                      epochId,       # uint32: >= 2
                      targetHash,    # bytes32: keccak256(url) or bytes32(agentId)
                      verdict,       # uint8: 1 = ALLOW, 2 = WARN, 3 = BLOCK
                      riskFlags,     # uint16
                      evidenceHash   # bytes32
                   ))
  leaf           = keccak256(0x00 || leafDigest)
  node           = keccak256(0x01 || min(a, b) || max(a, b))
"""
import argparse
import json
import os
import urllib.parse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from eth_abi import encode as abi_encode
from eth_utils import keccak

REPO_ROOT = Path(__file__).resolve().parent.parent
EPOCH_REGISTRY_ADDRESS = '0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44'
CHAIN_ID_CELO = 42220

LEAF_SCHEMA_V2 = keccak(text='verify402.finding.v2')

KIND_X402_ENDPOINT = 1
KIND_ERC8004_AGENT = 2

FLAG_MISSING_OUTPUT_SCHEMA = 1 << 0
FLAG_HEADER_OVERFLOW_16KB  = 1 << 1  # > 16,384 B -> BLOCK
FLAG_EMPTY_OR_NON_JSON_200 = 1 << 2
FLAG_MISSING_REG_BACKREF   = 1 << 3
FLAG_PAYTO_MISMATCH        = 1 << 4
FLAG_LONG_REPLAY_TIMEOUT   = 1 << 5
FLAG_UNREACHABLE_ENDPOINT  = 1 << 6
FLAG_ZERO_SERVICES         = 1 << 7
FLAG_LARGE_HEADER_8KB      = 1 << 8  # 8,193..16,384 B -> WARN only
FLAG_NOT_PAYABLE           = 1 << 9  # Non-402 or 402 without valid accepts[] -> BLOCK
FLAG_NETWORK_MISMATCH      = 1 << 10 # Requested network not offered -> BLOCK
FLAG_BAD_USDT_DOMAIN       = 1 << 11 # Celo USDT EIP-712 domain mismatch -> BLOCK

HEADER_WARN_BYTES = 8192
HEADER_BLOCK_BYTES = 16384

VERDICT_ALLOW = 1
VERDICT_WARN  = 2
VERDICT_BLOCK = 3


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def compute_endpoint_target_hash(url: str) -> bytes:
    return keccak(url.encode('utf-8'))


def compute_agent_target_hash(agent_id: int) -> bytes:
    return int(agent_id).to_bytes(32, 'big')


def compute_abi_leaf_digest(
    kind_id: int,
    chain_id: int,
    epoch_id: int,
    target_hash: bytes,
    verdict: int,
    risk_flags: int,
    evidence_hash: bytes,
) -> bytes:
    """Matches Verify402EscrowGuard.computeLeafDigest() byte-for-byte."""
    encoded = abi_encode(
        ['bytes32', 'uint8', 'uint256', 'uint32', 'bytes32', 'uint8', 'uint16', 'bytes32'],
        [LEAF_SCHEMA_V2, kind_id, chain_id, epoch_id, target_hash, verdict, risk_flags, evidence_hash],
    )
    return keccak(encoded)


def hash_leaf(digest_bytes: bytes) -> bytes:
    return keccak(b'\x00' + digest_bytes)


def hash_node(a: bytes, b: bytes) -> bytes:
    return keccak(b'\x01' + (a + b if a <= b else b + a))


def build_merkle_tree(digests: list[bytes]) -> tuple[str, list[list[str]]]:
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
                nxt.append(cur[i])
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


def _load_erc8004_audit(raw_dir: str) -> dict[str, Any]:
    for name in ('erc8004_audit.json', 'erc8004_109_audit.json'):
        path = os.path.join(raw_dir, name)
        if os.path.exists(path):
            with open(path, encoding='utf-8') as f:
                return json.load(f)
    raise FileNotFoundError(f'Neither erc8004_audit.json nor erc8004_109_audit.json found in {raw_dir}')


def _has_output_declaration_from_probe(r: dict[str, Any]) -> tuple[bool, bool, bool]:
    """Compute (has_bazaar_example, has_legacy_schema, has_any) from probe + saved decoded header."""
    has_bazaar = bool(r.get('has_bazaar_output_example'))
    has_legacy = bool(r.get('has_legacy_output_schema'))

    decoded = r.get('decoded_payment_required')
    if isinstance(decoded, dict):
        ext = decoded.get('extensions')
        if isinstance(ext, dict):
            baz = ext.get('bazaar')
            if isinstance(baz, dict) and isinstance(baz.get('info'), dict):
                out = baz['info'].get('output')
                if isinstance(out, dict) and out.get('example') is not None:
                    ex = out.get('example')
                    if (isinstance(ex, (dict, list)) and len(ex) > 0) or (isinstance(ex, str) and bool(ex.strip())):
                        has_bazaar = True
        for acc in (decoded.get('accepts') or []):
            if isinstance(acc, dict):
                os_val = acc.get('outputSchema') or (acc.get('extra') or {}).get('outputSchema') if isinstance(acc.get('extra'), dict) else acc.get('outputSchema')
                if isinstance(os_val, dict) and len(os_val) > 0:
                    has_legacy = True

    if not has_bazaar and not has_legacy and bool(r.get('has_live_schema')):
        has_legacy = True

    return has_bazaar, has_legacy, (has_bazaar or has_legacy)


def build_epoch_document(
    epoch_id: int,
    x402_probe: dict[str, Any],
    x402_disc: dict[str, Any],
    erc_audit: dict[str, Any],
    chain_id: int = CHAIN_ID_CELO,
    generated_at_utc: Optional[str] = None,
) -> dict[str, Any]:
    if epoch_id < 2:
        raise ValueError('Use scanner/build_epoch1.py for Epoch 1; build_epoch.py is for Epoch 2+.')

    timeout_by_url: dict[str, int] = {}
    for it in x402_disc.get('items', []):
        u = it.get('resource')
        mx = max([(a.get('maxTimeoutSeconds') or 0) for a in (it.get('accepts') or [])] or [0])
        if u:
            timeout_by_url[u] = int(mx)

    host_counts: Counter[str] = Counter()
    payto_counts: Counter[str] = Counter()

    entries_spec: list[tuple[int, bytes, dict[str, Any]]] = []

    # 1. Celo x402 endpoints
    x402_results = sorted(x402_probe.get('results', []), key=lambda x: x['url'])
    bazaar_cnt = 0
    legacy_cnt = 0

    for r in x402_results:
        url = r['url']
        host = (urllib.parse.urlparse(url).hostname or 'unknown').lower()
        host_counts[host] += 1
        for p in set(r.get('live_payTos') or r.get('declared_payTos') or []):
            if isinstance(p, str) and p.strip():
                payto_counts[p.lower()] += 1

        has_bazaar, has_legacy, has_decl = _has_output_declaration_from_probe(r)
        if has_bazaar:
            bazaar_cnt += 1
        if has_legacy:
            legacy_cnt += 1

        header_bytes = int(r.get('header_bytes') or 0)
        max_timeout = max(int(r.get('max_timeout_seconds') or 0), timeout_by_url.get(url, 0))
        outcome = r.get('outcome') or ''
        http_status = int(r.get('http_status') or 0)

        flags = 0
        if outcome in ('valid_402', 'http_402'):
            if r.get('valid_accept_count', 1) == 0:
                flags |= FLAG_NOT_PAYABLE
            else:
                if not has_decl:
                    flags |= FLAG_MISSING_OUTPUT_SCHEMA
                if header_bytes > HEADER_BLOCK_BYTES:
                    flags |= FLAG_HEADER_OVERFLOW_16KB
                elif header_bytes > HEADER_WARN_BYTES:
                    flags |= FLAG_LARGE_HEADER_8KB
                if r.get('payto_mismatch'):
                    flags |= FLAG_PAYTO_MISMATCH
                if max_timeout > 3600:
                    flags |= FLAG_LONG_REPLAY_TIMEOUT
                if r.get('bad_usdt_domain'):
                    flags |= FLAG_BAD_USDT_DOMAIN
        else:
            flags |= FLAG_NOT_PAYABLE
            if outcome in ('empty_200', 'unexpected_200'):
                flags |= FLAG_EMPTY_OR_NON_JSON_200
            if outcome == 'unreachable' or http_status >= 500 or http_status == 404:
                flags |= FLAG_UNREACHABLE_ENDPOINT

        if flags & (
            FLAG_HEADER_OVERFLOW_16KB
            | FLAG_PAYTO_MISMATCH
            | FLAG_EMPTY_OR_NON_JSON_200
            | FLAG_UNREACHABLE_ENDPOINT
            | FLAG_NOT_PAYABLE
            | FLAG_NETWORK_MISMATCH
            | FLAG_BAD_USDT_DOMAIN
        ):
            verdict = VERDICT_BLOCK
        elif flags != 0:
            verdict = VERDICT_WARN
        else:
            verdict = VERDICT_ALLOW

        raw_hdr = r.get('raw_payment_required_header') or ''
        raw_hdr_sha = '0x' + keccak(raw_hdr.encode('utf-8')).hex() if raw_hdr else None

        rec = {
            'kind': 'celo_x402_endpoint',
            'chainId': chain_id,
            'epochId': epoch_id,
            'target': url,
            'method': str(r.get('method') or 'GET').upper(),
            'host': host,
            'httpStatus': http_status,
            'headerBytes': header_bytes,
            'rawHeaderKeccak': raw_hdr_sha,
            'hasBazaarOutputExample': has_bazaar,
            'hasLegacyOutputSchema': has_legacy,
            'hasOutputDeclaration': has_decl,
            'maxTimeoutSeconds': max_timeout,
            'payToMismatch': bool(r.get('payto_mismatch')),
            'riskFlags': flags,
            'verdict': verdict,
        }
        entries_spec.append((KIND_X402_ENDPOINT, compute_endpoint_target_hash(url), rec))

    # 2. Celo ERC-8004 agents
    erc_agents = sorted(erc_audit.get('agents', []), key=lambda x: x['agentId'])
    for a in erc_agents:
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
            'chainId': chain_id,
            'epochId': epoch_id,
            'agentId': int(a['agentId']),
            'name': a.get('name') or '',
            'owner': a.get('owner') or '',
            'uriStatus': st,
            'hasRegBackref': bool(a.get('has_registration_backref')),
            'serviceCount': int(a.get('service_count') or 0),
            'x402Support': bool(a.get('x402Support')),
            'riskFlags': flags,
            'verdict': verdict,
        }
        entries_spec.append((KIND_ERC8004_AGENT, compute_agent_target_hash(int(a['agentId'])), rec))

    digests: list[bytes] = []
    leaves_out: list[dict[str, Any]] = []
    for kind_id, target_hash, rec in entries_spec:
        evidence_hash = keccak(canonical_json(rec).encode('utf-8'))
        dig = compute_abi_leaf_digest(
            kind_id=kind_id,
            chain_id=chain_id,
            epoch_id=epoch_id,
            target_hash=target_hash,
            verdict=rec['verdict'],
            risk_flags=rec['riskFlags'],
            evidence_hash=evidence_hash,
        )
        digests.append(dig)
        leaves_out.append({
            'record': rec,
            'leaf': {
                'schema': 'verify402.finding.v2',
                'kind': kind_id,
                'chainId': chain_id,
                'epochId': epoch_id,
                'targetHash': '0x' + target_hash.hex(),
                'verdict': rec['verdict'],
                'riskFlags': rec['riskFlags'],
                'evidenceHash': '0x' + evidence_hash.hex(),
            },
            'digest': '0x' + dig.hex(),
        })

    root, proofs = build_merkle_tree(digests)
    for item, pf in zip(leaves_out, proofs):
        item['proof'] = pf
        assert verify_local(root, item['digest'], pf), 'Local Merkle verification failed!'

    all_records = [item['record'] for item in leaves_out]
    x402_recs = [r for r in all_records if r['kind'] == 'celo_x402_endpoint']
    erc_recs = [r for r in all_records if r['kind'] == 'celo_erc8004_agent']

    issues_found = sum(1 for r in all_records if r['riskFlags'] != 0)
    block_cnt = sum(1 for r in all_records if r['verdict'] == VERDICT_BLOCK)
    warn_cnt = sum(1 for r in all_records if r['verdict'] == VERDICT_WARN)
    allow_cnt = sum(1 for r in all_records if r['verdict'] == VERDICT_ALLOW)

    total_x402 = len(x402_recs)
    top_operators = [
        {
            'host': h,
            'endpoints': c,
            'sharePct': round((c / total_x402) * 100, 1) if total_x402 else 0.0,
        }
        for h, c in host_counts.most_common(10)
    ]

    return {
        'epochId': epoch_id,
        'chainId': chain_id,
        'registryContract': EPOCH_REGISTRY_ADDRESS,
        'leafSchema': 'verify402.finding.v2',
        'generatedAtUtc': generated_at_utc or datetime.now(timezone.utc).isoformat(),
        'merkleSpec': (
            'leafDigest=keccak256(abi.encode(keccak256("verify402.finding.v2"),kind,chainId,epochId,'
            'targetHash,verdict,riskFlags,evidenceHash)); leaf=keccak256(0x00||leafDigest); '
            'node=keccak256(0x01||min(a,b)||max(a,b))'
        ),
        'merkleRoot': root,
        'summary': {
            'totalAudited': len(all_records),
            'x402Endpoints': total_x402,
            'uniqueX402Hosts': len(host_counts),
            'uniqueX402PayTos': len(payto_counts),
            'topOperators': top_operators,
            'erc8004Agents': len(erc_recs),
            'issuesFound': issues_found,
            'verdicts': {'ALLOW': allow_cnt, 'WARN': warn_cnt, 'BLOCK': block_cnt},
            'headerThresholds': {'warnBytes': HEADER_WARN_BYTES, 'blockBytes': HEADER_BLOCK_BYTES},
            'x402Highlights': {
                'bazaarOutputExampleCount': bazaar_cnt,
                'legacyOutputSchemaCount': legacy_cnt,
                'missingOutputDeclaration': sum(1 for r in x402_recs if r['riskFlags'] & FLAG_MISSING_OUTPUT_SCHEMA),
                'headerOverflowGt16KB': sum(1 for r in x402_recs if r['riskFlags'] & FLAG_HEADER_OVERFLOW_16KB),
                'largeHeader8KBto16KB': sum(1 for r in x402_recs if r['riskFlags'] & FLAG_LARGE_HEADER_8KB),
                'payToMismatch': sum(1 for r in x402_recs if r['riskFlags'] & FLAG_PAYTO_MISMATCH),
                'longReplayTimeoutGt3600s': sum(1 for r in x402_recs if r['riskFlags'] & FLAG_LONG_REPLAY_TIMEOUT),
            },
            'erc8004Highlights': {
                'brokenOrNonJsonUri': sum(
                    1 for r in erc_recs if r['riskFlags'] & (FLAG_EMPTY_OR_NON_JSON_200 | FLAG_UNREACHABLE_ENDPOINT)
                ),
                'missingRegBackref': sum(1 for r in erc_recs if r['riskFlags'] & FLAG_MISSING_REG_BACKREF),
                'zeroDeclaredServices': sum(1 for r in erc_recs if r['riskFlags'] & FLAG_ZERO_SERVICES),
            },
        },
        'entries': leaves_out,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description='Build or verify deterministic Epoch 2+ ABI-encoded Merkle tree.')
    parser.add_argument('--epoch', type=int, default=2, help='Epoch ID (>= 2)')
    parser.add_argument('--raw-dir', default=str(REPO_ROOT / 'data' / 'raw_epoch2'), help='Raw scan directory')
    parser.add_argument('--out', default='', help='Output epoch JSON path (default: data/epoch-<N>.json)')
    parser.add_argument('--check-root', default='', help='Assert computed Merkle root equals expected 0x... root')
    args = parser.parse_args()

    out_path = args.out or str(REPO_ROOT / 'data' / f'epoch-{args.epoch}.json')

    with open(os.path.join(args.raw_dir, 'x402_live_probe.json'), encoding='utf-8') as f:
        x402_probe = json.load(f)
    with open(os.path.join(args.raw_dir, 'x402_discovery.json'), encoding='utf-8') as f:
        x402_disc = json.load(f)
    erc_audit = _load_erc8004_audit(args.raw_dir)

    epoch_doc = build_epoch_document(args.epoch, x402_probe, x402_disc, erc_audit)
    s = epoch_doc['summary']
    print(
        f'BUILT EPOCH {args.epoch}: total={s["totalAudited"]} '
        f'(x402={s["x402Endpoints"]} across {s["uniqueX402Hosts"]} hosts / {s["uniqueX402PayTos"]} payTos, '
        f'erc8004={s["erc8004Agents"]}) issues={s["issuesFound"]} '
        f'(ALLOW={s["verdicts"]["ALLOW"]} WARN={s["verdicts"]["WARN"]} BLOCK={s["verdicts"]["BLOCK"]})'
    )
    print(f'MERKLE ROOT: {epoch_doc["merkleRoot"]}')

    if args.check_root:
        assert epoch_doc['merkleRoot'].lower() == args.check_root.lower(), (
            f'Root mismatch: got {epoch_doc["merkleRoot"]}, expected {args.check_root}'
        )
        print(f'CHECK PASSED: Epoch {args.epoch} Merkle root matches expected root exactly.')
        return

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(epoch_doc, f, ensure_ascii=False, indent=2)
    print(f'SAVED: {out_path} ({os.path.getsize(out_path):,} bytes)')


if __name__ == '__main__':
    main()
