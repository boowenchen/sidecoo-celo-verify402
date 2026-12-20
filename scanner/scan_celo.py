"""
Sidecoo Verify402 — Live Celo Mainnet x402 + ERC-8004 Ecosystem Scanner.
Reproducibly probes all live endpoints listed on api.x402.celo.org/discovery/resources
and audits Celo Mainnet ERC-8004 agents via forno.celo.org (zero API key required).
"""
import argparse, base64, json, os, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

CELO_RPC = os.environ.get('CELO_RPC', 'https://forno.celo.org')
ERC8004_ID = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432'
DISCOVERY_URL = 'https://api.x402.celo.org/discovery/resources'


def rpc_call(to_addr: str, data_hex: str) -> bytes:
    payload = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call', 'params': [{'to': to_addr, 'data': data_hex}, 'latest']}).encode()
    req = urllib.request.Request(CELO_RPC, data=payload, headers={'Content-Type': 'application/json', 'User-Agent': 'Verify402-Scanner/1.0'})
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read().decode())
    if 'error' in res or not res.get('result') or res['result'] == '0x':
        raise RuntimeError(res.get('error', 'empty_result'))
    return bytes.fromhex(res['result'][2:])


def probe_x402(url: str) -> dict:
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'Verify402-Scanner/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            body = r.read(16384)
            return {'url': url, 'http_status': r.status, 'outcome': 'empty_200' if not body.strip() else 'unexpected_200', 'header_bytes': 0, 'has_live_schema': False, 'payto_mismatch': False}
    except urllib.error.HTTPError as e:
        hdr = e.headers.get('PAYMENT-REQUIRED') or e.headers.get('payment-required') or ''
        hdr_bytes = len(hdr.encode('utf-8'))
        has_schema = False
        if hdr:
            try:
                decoded = json.loads(base64.b64decode(hdr + '=' * ((4 - len(hdr) % 4) % 4)).decode('utf-8', errors='replace'))
                for acc in (decoded.get('accepts') or []):
                    if acc.get('outputSchema') or (isinstance(acc.get('extra'), dict) and acc['extra'].get('outputSchema')):
                        has_schema = True
                if decoded.get('outputSchema'):
                    has_schema = True
            except Exception:
                pass
        return {'url': url, 'http_status': e.code, 'outcome': 'http_402' if e.code == 402 else f'http_{e.code}', 'header_bytes': hdr_bytes, 'has_live_schema': has_schema, 'payto_mismatch': False}
    except Exception:
        return {'url': url, 'http_status': 0, 'outcome': 'unreachable', 'header_bytes': 0, 'has_live_schema': False, 'payto_mismatch': False}


def audit_erc8004_agent(agent_id: int) -> dict:
    sel_owner = keccak(text='ownerOf(uint256)')[:4]
    sel_uri = keccak(text='tokenURI(uint256)')[:4]
    owner_raw = rpc_call(ERC8004_ID, '0x' + (sel_owner + abi_encode(['uint256'], [agent_id])).hex())
    owner = abi_decode(['address'], owner_raw)[0]
    uri_raw = rpc_call(ERC8004_ID, '0x' + (sel_uri + abi_encode(['uint256'], [agent_id])).hex())
    uri = abi_decode(['string'], uri_raw)[0].strip()
    if not uri:
        return {'agentId': agent_id, 'owner': owner, 'status': 'empty_uri', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}
    doc = None
    status = 'ok_http'
    try:
        if uri.startswith('data:application/json;base64,'):
            doc = json.loads(base64.b64decode(uri.split(',', 1)[1]).decode('utf-8'))
            status = 'ok_inline'
        elif uri.startswith('data:application/json,'):
            doc = json.loads(urllib.request.unquote(uri.split(',', 1)[1]))
            status = 'ok_inline'
        else:
            req = urllib.request.Request(uri, headers={'Accept': 'application/json', 'User-Agent': 'Verify402-Scanner/1.0'})
            with urllib.request.urlopen(req, timeout=12) as r:
                raw = r.read(65536).decode('utf-8', errors='replace').strip()
                if not raw:
                    return {'agentId': agent_id, 'owner': owner, 'status': 'empty_200', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}
                doc = json.loads(raw)
    except urllib.error.HTTPError as e:
        return {'agentId': agent_id, 'owner': owner, 'status': f'http_{e.code}', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}
    except json.JSONDecodeError:
        return {'agentId': agent_id, 'owner': owner, 'status': 'non_json_200', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}
    except Exception:
        return {'agentId': agent_id, 'owner': owner, 'status': 'unreachable', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}

    if not isinstance(doc, dict):
        return {'agentId': agent_id, 'owner': owner, 'status': 'json_not_object', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False}
    regs = doc.get('registrations') or []
    backref = any(isinstance(x, dict) and str(x.get('agentId')) == str(agent_id) and '42220' in str(x.get('agentRegistry', '')) for x in regs)
    services = doc.get('services') or doc.get('endpoints') or []
    return {
        'agentId': agent_id,
        'owner': owner,
        'status': status,
        'name': str(doc.get('name') or '')[:80],
        'has_registration_backref': backref,
        'service_count': len(services) if isinstance(services, list) else 0,
        'x402Support': bool(doc.get('x402Support')),
    }


def main():
    parser = argparse.ArgumentParser(description='Live Celo x402 + ERC-8004 scanner')
    parser.add_argument('--out-dir', default=str(Path(__file__).resolve().parent.parent / 'data' / 'live_scan'))
    parser.add_argument('--agent-start', type=int, default=10355)
    parser.add_argument('--agent-end', type=int, default=10364)
    args = parser.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)

    req = urllib.request.Request(DISCOVERY_URL, headers={'Accept': 'application/json', 'User-Agent': 'Verify402-Scanner/1.0'})
    with urllib.request.urlopen(req, timeout=20) as r:
        disc = json.loads(r.read().decode('utf-8'))
    urls = [it['resource'] for it in disc.get('items', []) if it.get('resource')]
    x402_res = [probe_x402(u) for u in urls]
    agents = []
    for aid in range(args.agent_start, args.agent_end + 1):
        try:
            agents.append(audit_erc8004_agent(aid))
        except Exception as e:
            agents.append({'agentId': aid, 'owner': '', 'status': f'rpc_error:{e}', 'name': '', 'has_registration_backref': False, 'service_count': 0, 'x402Support': False})

    now = datetime.now(timezone.utc).isoformat()
    with open(os.path.join(args.out_dir, 'x402_discovery.json'), 'w', encoding='utf-8') as f:
        json.dump(disc, f, indent=2)
    with open(os.path.join(args.out_dir, 'x402_live_probe.json'), 'w', encoding='utf-8') as f:
        json.dump({'probed_at_utc': now, 'results': x402_res}, f, indent=2)
    with open(os.path.join(args.out_dir, 'erc8004_audit.json'), 'w', encoding='utf-8') as f:
        json.dump({'audited_at_utc': now, 'chain_id': 42220, 'agents': agents}, f, indent=2)
    print(f'LIVE SCAN DONE: x402={len(x402_res)} endpoints, erc8004={len(agents)} agents -> {args.out_dir}')


if __name__ == '__main__':
    main()
