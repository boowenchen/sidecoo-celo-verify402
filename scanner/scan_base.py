"""
Sidecoo Verify402 — Base Mainnet (eip155:8453) x402 Ecosystem Scanner & Deterministic Epoch Builder.

- Reads live x402 sellers from Coinbase CDP official discovery API:
  https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources
- Filters strictly to Base Mainnet (`eip155:8453`) resources and diversifies across distinct hosts
  (capped at `--limit`, default 60, for respectful zero-abuse probing).
- Persists raw PAYMENT-REQUIRED headers and builds a deterministic ABI-encoded Merkle tree
  (LEAF_SCHEMA_V2, chainId=8453) ready to anchor on Verify402BaseEpochRegistry.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCANNER_DIR = str(Path(__file__).resolve().parent)
if SCANNER_DIR not in sys.path:
    sys.path.insert(0, SCANNER_DIR)

import build_epoch
import scan_celo

REPO_ROOT = Path(__file__).resolve().parent.parent
CDP_DISCOVERY_URL = 'https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources'
BASE_CHAIN_ID = 8453
BASE_NETWORK = 'eip155:8453'
USER_AGENT = 'Verify402-BaseScanner/1.0'


def fetch_base_discovery_sample(max_endpoints: int = 60, max_pages: int = 8, page_size: int = 100) -> dict[str, Any]:
    """Fetch a diverse sample of Base Mainnet (eip155:8453) x402 endpoints from Coinbase CDP discovery."""
    selected: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    host_counts: Counter[str] = Counter()
    reported_total = 0
    pages_fetched = 0

    for page_idx in range(max_pages):
        offset = page_idx * page_size
        url = f'{CDP_DISCOVERY_URL}?limit={page_size}&offset={offset}'
        req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, 'Accept': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode('utf-8'))
        except Exception:
            break
        pages_fetched += 1
        pag = data.get('pagination') or {}
        if isinstance(pag.get('total'), int):
            reported_total = max(reported_total, pag['total'])
        items = data.get('items') or []
        if not items:
            break

        for it in items:
            res_url = str(it.get('resource') or '').strip()
            if not res_url.startswith(('https://', 'http://')) or res_url in seen_urls:
                continue
            accepts = it.get('accepts') or []
            base_accepts = [
                a for a in accepts
                if isinstance(a, dict) and str(a.get('network', '')).strip().lower() in (BASE_NETWORK, 'base')
            ]
            if not base_accepts:
                continue
            host = urllib.parse.urlsplit(res_url).netloc.lower()
            if not host or host_counts[host] >= 3:
                continue
            seen_urls.add(res_url)
            host_counts[host] += 1
            selected.append({
                'resource': res_url,
                'description': str(it.get('description') or '')[:160],
                'basePayTos': sorted({str(a.get('payTo', '')).lower() for a in base_accepts if a.get('payTo')}),
                'assets': sorted({str(a.get('asset', '')).lower() for a in base_accepts if a.get('asset')}),
            })
            if len(selected) >= max_endpoints:
                break
        if len(selected) >= max_endpoints:
            break

    return {
        'source': CDP_DISCOVERY_URL,
        'network': BASE_NETWORK,
        'reportedGlobalTotal': reported_total,
        'pagesFetched': pages_fetched,
        'sampledCount': len(selected),
        'uniqueHosts': len(host_counts),
        'items': selected,
    }


def probe_base_endpoint(item: dict[str, Any], timeout: int = 10) -> dict[str, Any]:
    url = item['resource']
    decl_paytos = set(item.get('basePayTos') or [])
    method_used = 'GET'
    http_status = 0
    header_bytes = 0
    body_bytes = 0
    raw_header = ''
    has_bazaar = False
    has_legacy = False
    has_schema = False
    max_timeout = 0
    live_paytos: list[str] = []
    payto_mismatch = False
    outcome = 'unreachable'
    parse_error = None

    for method in ('GET', 'POST'):
        method_used = method
        try:
            body_data = b'{}' if method == 'POST' else None
            headers = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
            if method == 'POST':
                headers['Content-Type'] = 'application/json'
            req = urllib.request.Request(url, data=body_data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    http_status = r.status
                    resp_headers = dict(r.headers.items())
                    raw_body = r.read(65536)
            except urllib.error.HTTPError as e:
                http_status = e.code
                resp_headers = dict(e.headers.items()) if e.headers else {}
                raw_body = e.read(65536) if e.fp else b''

            if http_status == 405 and method == 'GET':
                continue

            body_bytes = len(raw_body)
            body_text = raw_body.decode('utf-8', errors='replace')

            if http_status == 402:
                outcome = 'valid_402'
                pr = ''
                for k, v in resp_headers.items():
                    if k.lower() in ('payment-required', 'x-payment-required'):
                        pr = v
                        break
                raw_header = pr
                header_bytes = len(pr.encode('utf-8'))
                parsed = None
                try:
                    if pr:
                        pad = '=' * ((4 - len(pr) % 4) % 4)
                        parsed = json.loads(base64.b64decode(pr + pad).decode('utf-8', errors='replace'))
                    elif body_text.strip():
                        parsed = json.loads(body_text)
                except Exception as exc:
                    parse_error = str(exc)[:120]

                decl = scan_celo.extract_output_declaration(parsed)
                has_bazaar = decl['has_bazaar_output_example']
                has_legacy = decl['has_legacy_output_schema']
                has_schema = decl['has_output_declaration']

                if isinstance(parsed, dict) and isinstance(parsed.get('accepts'), list):
                    for a in parsed['accepts']:
                        if not isinstance(a, dict):
                            continue
                        net = str(a.get('network', '')).strip().lower()
                        if net in (BASE_NETWORK, 'base', '') and isinstance(a.get('payTo'), str):
                            live_paytos.append(a['payTo'].lower())
                        mt = a.get('maxTimeoutSeconds')
                        if isinstance(mt, (int, float)) and mt > max_timeout:
                            max_timeout = int(mt)
                    live_set = set(live_paytos)
                    if decl_paytos and live_set and not (decl_paytos & live_set):
                        payto_mismatch = True
                break
            elif 200 <= http_status < 300:
                t = body_text.strip()
                outcome = 'empty_200' if t in ('', '{}', '[]', 'null', '{"data":[]}', '{"items":[]}') else 'unexpected_200'
                break
            else:
                outcome = f'http_{http_status}'
                break
        except Exception as exc:
            outcome = 'unreachable'
            parse_error = str(exc)[:120]
            break

    return {
        'url': url,
        'method': method_used,
        'http_status': http_status,
        'outcome': outcome,
        'header_bytes': header_bytes,
        'body_bytes': body_bytes,
        'raw_payment_required_header': raw_header,
        'has_bazaar_output_example': has_bazaar,
        'has_legacy_output_schema': has_legacy,
        'has_live_schema': has_schema,
        'max_timeout_seconds': max_timeout,
        'live_payTos': sorted(set(live_paytos)),
        'payto_mismatch': payto_mismatch,
        'parse_error': parse_error,
    }


def build_base_epoch(epoch_id: int, probe_results: list[dict[str, Any]], discovery_meta: dict[str, Any], registry_addr: str) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    hosts: Counter[str] = Counter()
    paytos: set[str] = set()

    for r in probe_results:
        url = r['url']
        hosts[urllib.parse.urlsplit(url).netloc.lower()] += 1
        for p in r.get('live_payTos') or []:
            paytos.add(p)

        flags = 0
        if r['outcome'] == 'valid_402':
            if not r['has_live_schema']:
                flags |= build_epoch.FLAG_MISSING_OUTPUT_SCHEMA
            if r['header_bytes'] > build_epoch.HEADER_BLOCK_BYTES:
                flags |= build_epoch.FLAG_HEADER_OVERFLOW_16KB
            elif r['header_bytes'] > build_epoch.HEADER_WARN_BYTES:
                flags |= build_epoch.FLAG_LARGE_HEADER_8KB
            if r['max_timeout_seconds'] > 3600:
                flags |= build_epoch.FLAG_LONG_REPLAY_TIMEOUT
            if r['payto_mismatch']:
                flags |= build_epoch.FLAG_PAYTO_MISMATCH
        elif r['outcome'] == 'empty_200':
            flags |= build_epoch.FLAG_EMPTY_OR_NON_JSON_200
        elif r['outcome'] == 'unreachable' or r['http_status'] >= 500 or r['http_status'] == 404:
            flags |= build_epoch.FLAG_UNREACHABLE_ENDPOINT

        block_mask = (
            build_epoch.FLAG_HEADER_OVERFLOW_16KB
            | build_epoch.FLAG_EMPTY_OR_NON_JSON_200
            | build_epoch.FLAG_PAYTO_MISMATCH
            | build_epoch.FLAG_UNREACHABLE_ENDPOINT
        )
        verdict = build_epoch.VERDICT_BLOCK if (flags & block_mask) else (build_epoch.VERDICT_WARN if flags else build_epoch.VERDICT_ALLOW)
        verdict_name = {1: 'ALLOW', 2: 'WARN', 3: 'BLOCK'}[verdict]

        records.append({
            'kind': 'x402_endpoint',
            'chainId': BASE_CHAIN_ID,
            'network': BASE_NETWORK,
            'target': url,
            'httpStatus': r['http_status'],
            'outcome': r['outcome'],
            'headerBytes': r['header_bytes'],
            'hasBazaarOutputExample': r['has_bazaar_output_example'],
            'hasLegacyOutputSchema': r['has_legacy_output_schema'],
            'maxTimeoutSeconds': r['max_timeout_seconds'],
            'payToMismatch': r['payto_mismatch'],
            'riskFlags': flags,
            'verdict': verdict,
            'verdictName': verdict_name,
        })

    records.sort(key=lambda x: x['target'])
    digests: list[bytes] = []
    entries: list[dict[str, Any]] = []
    for rec in records:
        ev_hash = build_epoch.keccak(build_epoch.canonical_json(rec).encode('utf-8'))
        t_hash = build_epoch.compute_endpoint_target_hash(rec['target'])
        dig = build_epoch.compute_abi_leaf_digest(
            kind_id=build_epoch.KIND_X402_ENDPOINT,
            chain_id=BASE_CHAIN_ID,
            epoch_id=epoch_id,
            target_hash=t_hash,
            verdict=rec['verdict'],
            risk_flags=rec['riskFlags'],
            evidence_hash=ev_hash,
        )
        digests.append(dig)
        entries.append({
            'digest': '0x' + dig.hex(),
            'targetHash': '0x' + t_hash.hex(),
            'evidenceHash': '0x' + ev_hash.hex(),
            'record': rec,
        })

    root_hex, proofs = build_epoch.build_merkle_tree(digests)
    for e, p in zip(entries, proofs):
        e['proof'] = list(p)
        assert build_epoch.verify_local(root_hex, e['digest'], e['proof'])

    allow_c = sum(1 for r in records if r['verdict'] == 1)
    warn_c = sum(1 for r in records if r['verdict'] == 2)
    block_c = sum(1 for r in records if r['verdict'] == 3)

    return {
        'schemaVersion': 'verify402.epoch.v2',
        'chain': 'base',
        'chainId': BASE_CHAIN_ID,
        'network': BASE_NETWORK,
        'registry': registry_addr,
        'epoch': epoch_id,
        'generatedAtUtc': datetime.now(timezone.utc).isoformat(),
        'merkleRoot': root_hex,
        'summary': {
            'totalAudited': len(records),
            'x402Endpoints': len(records),
            'erc8004Agents': 0,
            'uniqueX402Hosts': len(hosts),
            'uniqueX402PayTos': len(paytos),
            'reportedCdpDiscoveryTotal': discovery_meta.get('reportedGlobalTotal', 0),
            'issuesFound': warn_c + block_c,
            'verdicts': {'ALLOW': allow_c, 'WARN': warn_c, 'BLOCK': block_c},
            'headerThresholds': {'warnBytes': build_epoch.HEADER_WARN_BYTES, 'blockBytes': build_epoch.HEADER_BLOCK_BYTES},
            'x402Highlights': {
                'bazaarOutputExampleCount': sum(1 for r in records if r['hasBazaarOutputExample']),
                'legacyOutputSchemaCount': sum(1 for r in records if r['hasLegacyOutputSchema']),
                'missingOutputDeclaration': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_MISSING_OUTPUT_SCHEMA),
                'headerOverflowGt16KB': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_HEADER_OVERFLOW_16KB),
                'largeHeader8KBto16KB': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_LARGE_HEADER_8KB),
                'payToMismatch': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_PAYTO_MISMATCH),
                'emptyOrNonJson200': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_EMPTY_OR_NON_JSON_200),
                'unreachable': sum(1 for r in records if r['riskFlags'] & build_epoch.FLAG_UNREACHABLE_ENDPOINT),
            },
        },
        'entries': entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description='Scan Base Mainnet x402 sellers via CDP discovery and build Merkle epoch.')
    parser.add_argument('--epoch', type=int, default=1)
    parser.add_argument('--limit', type=int, default=50)
    parser.add_argument('--registry', default=os.environ.get('BASE_EPOCH_REGISTRY', ''))
    parser.add_argument('--raw-dir', default=str(REPO_ROOT / 'data' / 'raw_base_epoch1'))
    parser.add_argument('--out', default='')
    parser.add_argument('--reuse-raw', action='store_true', help='Build from existing raw-dir files without re-probing')
    args = parser.parse_args()

    out_path = Path(args.out or (REPO_ROOT / 'data' / f'base-epoch-{args.epoch}.json'))
    raw_dir = Path(args.raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)

    if args.reuse_raw and (raw_dir / 'cdp_discovery.json').exists() and (raw_dir / 'base_live_probe.json').exists():
        disc = json.loads((raw_dir / 'cdp_discovery.json').read_text(encoding='utf-8'))
        results = json.loads((raw_dir / 'base_live_probe.json').read_text(encoding='utf-8'))['results']
    else:
        disc = fetch_base_discovery_sample(max_endpoints=args.limit)
        (raw_dir / 'cdp_discovery.json').write_text(json.dumps(disc, ensure_ascii=False, indent=2), encoding='utf-8')
        print(f'BASE DISCOVERY: sampled={disc["sampledCount"]} uniqueHosts={disc["uniqueHosts"]} globalTotal={disc["reportedGlobalTotal"]}')

        results = []
        with ThreadPoolExecutor(max_workers=10) as ex:
            futs = [ex.submit(probe_base_endpoint, it) for it in disc['items']]
            for f in as_completed(futs):
                results.append(f.result())

        results.sort(key=lambda x: x['url'])
        (raw_dir / 'base_live_probe.json').write_text(json.dumps({'results': results}, ensure_ascii=False, indent=2), encoding='utf-8')

    epoch_doc = build_base_epoch(args.epoch, results, disc, args.registry)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(epoch_doc, ensure_ascii=False, indent=2), encoding='utf-8')
    s = epoch_doc['summary']
    print(
        f'BUILT BASE EPOCH {args.epoch}: total={s["totalAudited"]} hosts={s["uniqueX402Hosts"]} '
        f'issues={s["issuesFound"]} verdicts={s["verdicts"]} root={epoch_doc["merkleRoot"]}'
    )


if __name__ == '__main__':
    main()
