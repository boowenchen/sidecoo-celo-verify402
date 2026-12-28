"""
Sidecoo Verify402 — Automated Weekly Epoch Publisher (Zero-LLM, Zero-Custody).

Designed for GitHub Actions weekly cron (Public Repo free tier) and local runs:
1. Reads current `latestEpochId()` from Verify402Registry (Celo 42220) or Verify402BaseEpochRegistry (Base 8453).
2. Builds `next_epoch = latest + 1` from an existing built epoch JSON (`--epoch-json`) or triggers scan+build.
3. Optionally computes Preflight x vet402 Delivery Drift across up to `--vet402-sample` distinct valid_402 endpoints
   (capped so monthly free vet402 quota of 3,000 calls is never exhausted).
4. Anchors `publishAuditEpoch(next_epoch, root, totalAudited, issuesFound, reportURI)` using minimal-privilege
   publisher key (`CELO_EPOCH_PUBLISHER_KEY` / `BASE_EPOCH_PUBLISHER_KEY`).
5. Verifies `verifyFinding()` positive + 1-bit tamper negative on-chain and updates `docs/epoch-latest.json`
   and `docs/epochs-index.json`.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eth_abi import encode as abi_encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER_DIR = Path(__file__).resolve().parent

CHAIN_CONFIGS = {
    'celo': {
        'chain_id': 42220,
        'network': 'eip155:42220',
        'rpc_default': 'https://forno.celo.org',
        'registry_default': '0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44',
        'key_env': 'CELO_EPOCH_PUBLISHER_KEY',
        'max_gas_native': 0.5,
        'pages_prefix': 'https://boowenchen.github.io/sidecoo-celo-verify402',
    },
    'base': {
        'chain_id': 8453,
        'network': 'eip155:8453',
        'rpc_default': 'https://mainnet.base.org',
        'registry_default': '',
        'key_env': 'BASE_EPOCH_PUBLISHER_KEY',
        'max_gas_native': 0.0005,
        'pages_prefix': 'https://boowenchen.github.io/sidecoo-celo-verify402',
    },
}


def rpc_call(rpc_url: str, method: str, params: list[Any]) -> Any:
    payload = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode('utf-8')
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={'Content-Type': 'application/json', 'User-Agent': 'Verify402-CI/1.2'},
    )
    with urllib.request.urlopen(req, timeout=25) as r:
        res = json.loads(r.read().decode('utf-8'))
    if 'error' in res:
        raise RuntimeError(f'RPC error {method}: {res["error"]}')
    return res['result']


def sel(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def read_latest_epoch_id(rpc_url: str, registry: str) -> int:
    raw = rpc_call(rpc_url, 'eth_call', [{'to': registry, 'data': '0x' + sel('latestEpochId()').hex()}, 'latest'])
    return int(raw, 16)


def compute_vet402_drift(epoch_doc: dict[str, Any], network: str, api_key: str, max_sample: int = 25) -> dict[str, Any]:
    """Cross-check live preflight verdicts against vet402 L1 delivery history (capped for free-tier safety)."""
    api_key = api_key.lstrip('\ufeff').strip()
    if not api_key:
        return {'enabled': False}

    entries = epoch_doc.get('entries') or []
    seen_canonical: set[str] = set()
    sample_targets: list[dict[str, Any]] = []
    for e in entries:
        rec = e.get('record') or {}
        if not str(rec.get('kind') or '').endswith('x402_endpoint'):
            continue
        url = str(rec.get('target') or '')
        if not url.startswith(('http://', 'https://')):
            continue
        u = urllib.parse.urlsplit(url)
        canonical = f'{u.scheme}://{u.netloc}{u.path}'
        if canonical in seen_canonical:
            continue
        seen_canonical.add(canonical)
        method = str(rec.get('method') or 'GET').upper()
        sample_targets.append({
            'url': canonical,
            'method': method,
            'verdict': rec.get('verdict'),
            'verdictName': rec.get('verdictName'),
        })
        if len(sample_targets) >= max_sample:
            break

    delivered = 0
    none_on_record = 0
    unavailable = 0
    allow_but_no_delivery: list[str] = []
    warn_but_delivered: list[str] = []

    for item in sample_targets:
        params = urllib.parse.urlencode({'url': item['url'], 'method': item['method'], 'network': network})
        req = urllib.request.Request(
            f'https://vet402.com/api/v1/decision?{params}',
            headers={'Authorization': f'Bearer {api_key.strip()}', 'User-Agent': 'Verify402-CI/1.2'},
        )
        status = 'unavailable'
        at = None
        try:
            with urllib.request.urlopen(req, timeout=6) as r:
                d = json.loads(r.read().decode('utf-8'))
            if d.get('not_in_catalog') or d.get('network_unmatched'):
                status = 'none_on_record'
            else:
                ea = d.get('evidence_age') or {}
                at = ea.get('last_delivered_at')
                status = 'delivered' if at else 'none_on_record'
        except Exception:
            status = 'unavailable'

        if status == 'delivered':
            delivered += 1
            if item.get('verdict') == 2:
                warn_but_delivered.append(item['url'])
        elif status == 'none_on_record':
            none_on_record += 1
            if item.get('verdict') == 1:
                allow_but_no_delivery.append(item['url'])
        else:
            unavailable += 1

    return {
        'enabled': True,
        'network': network,
        'sampledDistinctEndpoints': len(sample_targets),
        'delivered': delivered,
        'noneOnRecord': none_on_record,
        'unavailable': unavailable,
        'driftAllowWithoutDeliveryCount': len(allow_but_no_delivery),
        'driftWarnWithDeliveryCount': len(warn_but_delivered),
        'driftAllowWithoutDeliverySample': allow_but_no_delivery[:5],
        'driftWarnWithDeliverySample': warn_but_delivered[:5],
    }


def send_publish_tx(
    rpc_url: str,
    chain_id: int,
    pk: str,
    registry: str,
    epoch_id: int,
    merkle_root_hex: str,
    total_audited: int,
    issues_found: int,
    report_uri: str,
    max_gas_native: float,
) -> dict[str, Any]:
    acct = Account.from_key(pk)
    sender = acct.address
    root_bytes = bytes.fromhex(merkle_root_hex[2:])
    calldata = sel('publishAuditEpoch(uint32,bytes32,uint32,uint32,string)') + abi_encode(
        ['uint32', 'bytes32', 'uint32', 'uint32', 'string'],
        [epoch_id, root_bytes, total_audited, issues_found, report_uri],
    )
    data_hex = '0x' + calldata.hex()

    # Preflight simulation
    rpc_call(rpc_url, 'eth_call', [{'from': sender, 'to': registry, 'data': data_hex}, 'latest'])
    est = int(rpc_call(rpc_url, 'eth_estimateGas', [{'from': sender, 'to': registry, 'data': data_hex}]), 16)
    gas_limit = int(est * 1.25) + 30_000
    gas_price = int(rpc_call(rpc_url, 'eth_gasPrice', []), 16)
    max_fee = max(int(gas_price * 1.5), gas_price + 100_000)
    prio = max(int(gas_price * 0.15), 1_000_000) if chain_id == 8453 else max(int(gas_price * 0.2), 1_000_000_000)
    if prio > max_fee:
        prio = max_fee
    worst = (gas_limit * max_fee) / 1e18
    assert worst <= max_gas_native, f'Worst gas {worst:.6f} exceeds cap {max_gas_native}'

    nonce = int(rpc_call(rpc_url, 'eth_getTransactionCount', [sender, 'pending']), 16)
    tx = {
        'type': 2,
        'chainId': chain_id,
        'nonce': nonce,
        'to': registry,
        'value': 0,
        'data': data_hex,
        'gas': gas_limit,
        'maxPriorityFeePerGas': prio,
        'maxFeePerGas': max_fee,
    }
    signed = Account.sign_transaction(tx, pk)
    raw = signed.raw_transaction.hex()
    if not raw.startswith('0x'):
        raw = '0x' + raw
    tx_hash = rpc_call(rpc_url, 'eth_sendRawTransaction', [raw])

    rec = None
    for _ in range(45):
        rec = rpc_call(rpc_url, 'eth_getTransactionReceipt', [tx_hash])
        if rec is not None:
            break
        time.sleep(1.5)
    assert rec and int(rec['status'], 16) == 1, f'publishAuditEpoch failed: {rec}'

    return {
        'txHash': tx_hash,
        'blockNumber': int(rec['blockNumber'], 16),
        'gasUsed': int(rec['gasUsed'], 16),
        'publisher': sender,
    }


def verify_onchain_merkle(rpc_url: str, registry: str, epoch_id: int, epoch_doc: dict[str, Any]) -> bool:
    entries = epoch_doc.get('entries') or []
    if not entries:
        return False
    sample = entries[0]
    dig_b = bytes.fromhex(sample['digest'][2:])
    proof_b = [bytes.fromhex(p[2:]) for p in sample['proof']]
    q_pos = sel('verifyFinding(uint32,bytes32,bytes32[])') + abi_encode(['uint32', 'bytes32', 'bytes32[]'], [epoch_id, dig_b, proof_b])
    pos_ok = int(rpc_call(rpc_url, 'eth_call', [{'to': registry, 'data': '0x' + q_pos.hex()}, 'latest']), 16) == 1
    bad_dig = (int.from_bytes(dig_b, 'big') ^ 1).to_bytes(32, 'big')
    q_neg = sel('verifyFinding(uint32,bytes32,bytes32[])') + abi_encode(['uint32', 'bytes32', 'bytes32[]'], [epoch_id, bad_dig, proof_b])
    neg_ok = int(rpc_call(rpc_url, 'eth_call', [{'to': registry, 'data': '0x' + q_neg.hex()}, 'latest']), 16) == 0
    return pos_ok and neg_ok


def update_docs_index(
    chain_key: str,
    registry: str,
    epoch_id: int,
    epoch_doc: dict[str, Any],
    tx_info: dict[str, Any] | None,
    drift: dict[str, Any],
) -> None:
    docs_dir = REPO_ROOT / 'docs'
    docs_dir.mkdir(parents=True, exist_ok=True)
    prefix = '' if chain_key == 'celo' else f'{chain_key}-'
    latest_path = docs_dir / f'{prefix}epoch-latest.json'
    summary_doc = {
        'chain': chain_key,
        'chainId': epoch_doc.get('chainId'),
        'registry': epoch_doc.get('registry') or registry,
        'epoch': epoch_id,
        'generatedAtUtc': epoch_doc.get('generatedAtUtc'),
        'merkleRoot': epoch_doc.get('merkleRoot'),
        'summary': epoch_doc.get('summary'),
        'vet402DeliveryDrift': drift,
        'onchain': tx_info,
    }
    latest_path.write_text(json.dumps(summary_doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    index_path = docs_dir / 'epochs-index.json'
    if index_path.exists():
        index_doc = json.loads(index_path.read_text(encoding='utf-8'))
    else:
        index_doc = {'updatedAtUtc': '', 'epochs': []}

    index_doc['updatedAtUtc'] = datetime.now(timezone.utc).isoformat()
    epochs_list = [e for e in index_doc.get('epochs', []) if not (e.get('chain') == chain_key and e.get('epoch') == epoch_id)]
    epochs_list.append({
        'chain': chain_key,
        'chainId': epoch_doc.get('chainId'),
        'epoch': epoch_id,
        'generatedAtUtc': epoch_doc.get('generatedAtUtc'),
        'merkleRoot': epoch_doc.get('merkleRoot'),
        'totalAudited': epoch_doc['summary']['totalAudited'],
        'issuesFound': epoch_doc['summary']['issuesFound'],
        'verdicts': epoch_doc['summary']['verdicts'],
        'txHash': tx_info['txHash'] if tx_info else None,
        'blockNumber': tx_info['blockNumber'] if tx_info else None,
        'vet402Delivered': drift.get('delivered') if drift.get('enabled') else None,
    })
    epochs_list.sort(key=lambda x: (x['chain'], x['epoch']))
    index_doc['epochs'] = epochs_list
    index_path.write_text(json.dumps(index_doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def check_anomaly_guard(chain_key: str, epoch_doc: dict[str, Any]) -> None:
    """Abort before broadcasting on-chain if RPC/network outages produce an obviously degraded scan."""
    summary = epoch_doc.get('summary') or {}
    total = int(summary.get('totalAudited') or 0)
    verdicts = summary.get('verdicts') or {}
    block_cnt = int(verdicts.get('BLOCK') or 0)
    if total < 10:
        raise RuntimeError(f'Anomaly guard: totalAudited={total} (< 10); refusing to anchor degraded epoch on-chain.')
    block_ratio = block_cnt / total if total else 1.0
    if block_ratio > 0.60:
        raise RuntimeError(
            f'Anomaly guard: BLOCK ratio {block_cnt}/{total} ({block_ratio:.0%}) > 60%; likely RPC/network outage.'
        )
    prefix = '' if chain_key == 'celo' else f'{chain_key}-'
    prev_path = REPO_ROOT / 'docs' / f'{prefix}epoch-latest.json'
    if prev_path.exists():
        try:
            prev_total = int((json.loads(prev_path.read_text(encoding='utf-8')).get('summary') or {}).get('totalAudited') or 0)
            if prev_total >= 20 and total < prev_total * 0.5:
                raise RuntimeError(
                    f'Anomaly guard: totalAudited dropped from {prev_total} to {total} (>50% drop); refusing to anchor.'
                )
        except RuntimeError:
            raise
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description='Automated Verify402 epoch scan, build & on-chain anchor.')
    parser.add_argument('--chain', choices=['celo', 'base'], default='celo')
    parser.add_argument('--rpc', default='')
    parser.add_argument('--registry', default='')
    parser.add_argument('--epoch-json', default='', help='Use pre-built epoch JSON instead of running scanner')
    parser.add_argument('--vet402-sample', type=int, default=25, help='Max distinct endpoints to cross-check with vet402')
    parser.add_argument('--dry-run', action='store_true', help='Skip on-chain broadcast')
    parser.add_argument('--allow-anomaly', action='store_true', help='Bypass anomaly guard')
    args = parser.parse_args()

    cfg = CHAIN_CONFIGS[args.chain]
    rpc_url = args.rpc or os.environ.get(f'{args.chain.upper()}_RPC', cfg['rpc_default'])
    registry_raw = args.registry or os.environ.get(f'{args.chain.upper()}_EPOCH_REGISTRY', cfg['registry_default'])
    if not registry_raw:
        raise SystemExit(f'Missing registry address for chain={args.chain}')
    registry = to_checksum_address(registry_raw)

    latest_id = read_latest_epoch_id(rpc_url, registry)
    next_epoch = latest_id + 1
    print(f'[{args.chain.upper()}] registry={registry} latestEpochId={latest_id} -> next_epoch={next_epoch}')

    if args.epoch_json:
        epoch_path = Path(args.epoch_json)
        epoch_doc = json.loads(epoch_path.read_text(encoding='utf-8'))
        ep_num = int(epoch_doc.get('epoch') or epoch_doc.get('epochId') or 0)
        assert ep_num == next_epoch, f'Expected epoch {next_epoch}, got {ep_num}'
    else:
        if args.chain != 'celo':
            raise SystemExit('For base chain, run scanner/scan_base.py first and pass --epoch-json')
        raw_dir = REPO_ROOT / 'data' / f'raw_epoch{next_epoch}'
        epoch_path = REPO_ROOT / 'data' / f'epoch-{next_epoch}.json'
        subprocess.run(
            [sys.executable, str(SCANNER_DIR / 'scan_celo.py'), '--out-dir', str(raw_dir)],
            check=True,
        )
        subprocess.run(
            [sys.executable, str(SCANNER_DIR / 'build_epoch.py'), '--epoch', str(next_epoch), '--raw-dir', str(raw_dir), '--out', str(epoch_path)],
            check=True,
        )
        epoch_doc = json.loads(epoch_path.read_text(encoding='utf-8'))

    vet_key = os.environ.get('VET402_API_KEY', '').lstrip('\ufeff').strip()
    drift = compute_vet402_drift(epoch_doc, cfg['network'], vet_key, max_sample=args.vet402_sample)
    print('VET402_DRIFT:', json.dumps(drift))

    report_name = f'epoch-{next_epoch}.json' if args.chain == 'celo' else f'base-epoch-{next_epoch}.json'
    report_uri = f'https://raw.githubusercontent.com/boowenchen/sidecoo-celo-verify402/main/data/{report_name}'

    if not args.allow_anomaly:
        check_anomaly_guard(args.chain, epoch_doc)

    tx_info = None
    if not args.dry_run:
        pk = os.environ.get(cfg['key_env'], '').lstrip('\ufeff').strip()
        if not pk:
            raise SystemExit(f'Missing {cfg["key_env"]} environment variable')
        tx_info = send_publish_tx(
            rpc_url=rpc_url,
            chain_id=cfg['chain_id'],
            pk=pk,
            registry=registry,
            epoch_id=next_epoch,
            merkle_root_hex=epoch_doc['merkleRoot'],
            total_audited=int(epoch_doc['summary']['totalAudited']),
            issues_found=int(epoch_doc['summary']['issuesFound']),
            report_uri=report_uri,
            max_gas_native=cfg['max_gas_native'],
        )
        print('PUBLISHED_ONCHAIN:', json.dumps(tx_info))
        time.sleep(2)
        ok = verify_onchain_merkle(rpc_url, registry, next_epoch, epoch_doc)
        assert ok, 'Post-publish on-chain Merkle verification failed!'
        print('ONCHAIN_MERKLE_VERIFIED: True')

    update_docs_index(args.chain, registry, next_epoch, epoch_doc, tx_info, drift)
    print(f'UPDATED DOCS INDEX for {args.chain} epoch {next_epoch}')


if __name__ == '__main__':
    main()
