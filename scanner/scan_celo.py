"""
Sidecoo Verify402 — Live Celo Mainnet x402 + ERC-8004 Ecosystem Scanner (v2).
- Paginates all resources from api.x402.celo.org/discovery/resources (118+ endpoints).
- Saves raw PAYMENT-REQUIRED headers + decoded JSON so every epoch can be audited/recomputed.
- Supports x402 v2 extensions.bazaar.info.output.example alongside legacy outputSchema.
- Checks header size against Node.js/undici default 16,384 B limit (>16,384 B BLOCK; 8,193..16,384 B WARN).
- Compares live 402 payTo addresses against discovery declarations (real payto_mismatch check).
- Reports both endpoint counts and distinct operator counts (unique hosts & unique payTo addresses).
"""
import argparse
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

CELO_RPC = os.environ.get('CELO_RPC', 'https://forno.celo.org')
ERC8004_ID = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432'
DISCOVERY_URL = 'https://api.x402.celo.org/discovery/resources'
USER_AGENT = 'Verify402-Scanner/2.0'

HEADER_WARN_BYTES = 8192
HEADER_BLOCK_BYTES = 16384


def rpc_call(to_addr: str, data_hex: str) -> bytes:
    payload = json.dumps({
        'jsonrpc': '2.0',
        'id': 1,
        'method': 'eth_call',
        'params': [{'to': to_addr, 'data': data_hex}, 'latest'],
    }).encode('utf-8')
    req = urllib.request.Request(
        CELO_RPC,
        data=payload,
        headers={'Content-Type': 'application/json', 'User-Agent': USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read().decode('utf-8'))
    if 'error' in res or not res.get('result') or res['result'] == '0x':
        raise RuntimeError(res.get('error', 'empty_result'))
    return bytes.fromhex(res['result'][2:])


def extract_output_declaration(parsed: Any) -> dict[str, bool]:
    """Check both x402 v2 bazaar output declarations and legacy outputSchema fields.

    Kept as a clean standalone helper so external PRs (e.g. @vet402) integrate cleanly.
    """
    has_bazaar_example = False
    has_legacy_schema = False

    if not isinstance(parsed, dict):
        return {
            'has_bazaar_output_example': False,
            'has_legacy_output_schema': False,
            'has_output_declaration': False,
        }

    # x402 v2 bazaar extension: extensions.bazaar.info.output.example
    extensions = parsed.get('extensions')
    if isinstance(extensions, dict):
        bazaar = extensions.get('bazaar')
        if isinstance(bazaar, dict):
            info = bazaar.get('info')
            if isinstance(info, dict):
                out = info.get('output')
                if isinstance(out, dict) and out.get('example') is not None:
                    ex = out.get('example')
                    if (isinstance(ex, (dict, list)) and len(ex) > 0) or (isinstance(ex, str) and bool(ex.strip())):
                        has_bazaar_example = True

    # Legacy x402 v1 / accepts[].outputSchema / extra.outputSchema
    top_os = parsed.get('outputSchema')
    if isinstance(top_os, dict) and len(top_os) > 0:
        has_legacy_schema = True
    for acc in (parsed.get('accepts') or []):
        if not isinstance(acc, dict):
            continue
        os_val = acc.get('outputSchema')
        if not os_val and isinstance(acc.get('extra'), dict):
            os_val = acc['extra'].get('outputSchema')
        if isinstance(os_val, dict) and len(os_val) > 0:
            has_legacy_schema = True

    return {
        'has_bazaar_output_example': has_bazaar_example,
        'has_legacy_output_schema': has_legacy_schema,
        'has_output_declaration': has_bazaar_example or has_legacy_schema,
    }


def _http_get_json(url: str, timeout: int = 20) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))


def fetch_all_discovery_resources(
    base_url: str = DISCOVERY_URL,
    page_limit: int = 100,
    max_pages: int = 50,
    fetch_json: Callable[[str], dict[str, Any]] = _http_get_json,
) -> dict[str, Any]:
    """Paginate through Celo x402 discovery resources using limit & offset."""
    all_items: list[dict[str, Any]] = []
    seen_resources: set[str] = set()
    offset = 0
    reported_total: Optional[int] = None
    x402_version = 2
    pages_fetched = 0

    for _ in range(max_pages):
        sep = '&' if '?' in base_url else '?'
        page_url = f'{base_url}{sep}limit={page_limit}&offset={offset}'
        page = fetch_json(page_url)
        pages_fetched += 1
        if 'x402Version' in page:
            x402_version = page['x402Version']

        pagination = page.get('pagination') if isinstance(page.get('pagination'), dict) else {}
        if reported_total is None:
            for candidate in (pagination.get('total'), page.get('total')):
                if isinstance(candidate, int) and candidate >= 0:
                    reported_total = candidate
                    break

        items = page.get('items') or []
        if not isinstance(items, list) or len(items) == 0:
            break

        added_this_page = 0
        for item in items:
            res_url = item.get('resource') if isinstance(item, dict) else None
            if res_url and res_url in seen_resources:
                continue
            if res_url:
                seen_resources.add(res_url)
            all_items.append(item)
            added_this_page += 1

        offset += len(items)
        if reported_total is not None and offset >= reported_total:
            break
        if len(items) < page_limit or added_this_page == 0:
            break

    return {
        'x402Version': x402_version,
        'fetchedAtUtc': datetime.now(timezone.utc).isoformat(),
        'pagesFetched': pages_fetched,
        'reportedTotal': reported_total if reported_total is not None else len(all_items),
        'totalCollected': len(all_items),
        'items': all_items,
    }


def extract_paytos_from_accepts(accepts: Any, network: Optional[str] = 'eip155:42220') -> list[str]:
    """Extract payTo addresses, scoped to the target network when network fields are present."""
    found: list[str] = []
    if not isinstance(accepts, list):
        return found
    has_network_field = any(isinstance(a, dict) and isinstance(a.get('network'), str) and a['network'].strip() for a in accepts)
    target_net = network.lower() if network else None
    for acc in accepts:
        if not isinstance(acc, dict):
            continue
        if target_net and has_network_field:
            acc_net = str(acc.get('network') or '').strip().lower()
            if acc_net not in (target_net, 'celo'):
                continue
        if isinstance(acc.get('payTo'), str) and acc['payTo'].strip():
            addr = acc['payTo'].strip().lower()
            if addr not in found:
                found.append(addr)
    return found


def has_payto_mismatch(declared_paytos: Optional[list[str]], live_accepts: Any, network: str = 'eip155:42220') -> tuple[list[str], bool]:
    """Compare live payTo addresses against discovery-declared payTo addresses on the same network."""
    declared_set = {p.lower() for p in (declared_paytos or []) if isinstance(p, str) and p.strip()}
    live_paytos = extract_paytos_from_accepts(live_accepts, network=network)
    mismatch = bool(declared_set and live_paytos and not set(live_paytos).issubset(declared_set))
    return live_paytos, mismatch


def decode_payment_required_header(hdr: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    if not hdr:
        return None, None
    try:
        norm = hdr.replace('-', '+').replace('_', '/')
        pad = '=' * ((4 - len(norm) % 4) % 4)
        decoded_str = base64.b64decode(norm + pad).decode('utf-8', errors='replace')
        obj = json.loads(decoded_str)
        return (obj if isinstance(obj, dict) else None), None
    except Exception as exc:
        return None, str(exc)[:160]


def declared_method(item: Any) -> Optional[str]:
    """HTTP method a discovery item declares: metadata.method, else the Bazaar input method."""
    def child(node: Any, key: str) -> Any:
        return node.get(key) if isinstance(node, dict) else None

    bazaar_input = child(child(child(child(item, 'extensions'), 'bazaar'), 'info'), 'input')
    for value in (child(child(item, 'metadata'), 'method'), child(bazaar_input, 'method')):
        if isinstance(value, str) and value.strip():
            return value.strip().upper()
    return None


def probe_x402(
    url: str,
    declared_paytos: Optional[list[str]] = None,
    timeout: int = 12,
    preferred_method: Optional[str] = None,
) -> dict[str, Any]:
    """Probe a single x402 endpoint with GET -> POST fallback on any non-402 status."""
    declared_set = {p.lower() for p in (declared_paytos or []) if isinstance(p, str) and p.strip()}
    best_non402: Optional[dict[str, Any]] = None
    methods: tuple[str, ...] = ('POST', 'GET') if (preferred_method or '').upper() == 'POST' else ('GET', 'POST')

    for method in methods:
        headers = {'Accept': 'application/json', 'User-Agent': USER_AGENT}
        data = None
        if method == 'POST':
            headers['Content-Type'] = 'application/json'
            data = b'{}'

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(16384)
                trimmed = body.decode('utf-8', errors='replace').strip()
                is_empty = trimmed in ('', '{}', '[]', 'null', '{"data":[]}', '{"items":[]}')
                cand = {
                    'url': url,
                    'method': method,
                    'http_status': r.status,
                    'outcome': 'empty_200' if is_empty else 'unexpected_200',
                    'header_bytes': 0,
                    'header_overflow_16kb': False,
                    'large_header_8kb': False,
                    'raw_payment_required_header': '',
                    'decoded_payment_required': None,
                    'parse_err': None,
                    'has_bazaar_output_example': False,
                    'has_legacy_output_schema': False,
                    'has_live_schema': False,
                    'max_timeout_seconds': 0,
                    'valid_accept_count': 0,
                    'bad_usdt_domain': False,
                    'declared_payTos': sorted(declared_set),
                    'live_payTos': [],
                    'payto_mismatch': False,
                }
                if best_non402 is None or best_non402['http_status'] in (404, 405):
                    best_non402 = cand
                continue
        except urllib.error.HTTPError as e:
            if e.code != 402:
                cand = {
                    'url': url,
                    'method': method,
                    'http_status': e.code,
                    'outcome': f'http_{e.code}',
                    'header_bytes': 0,
                    'header_overflow_16kb': False,
                    'large_header_8kb': False,
                    'raw_payment_required_header': '',
                    'decoded_payment_required': None,
                    'parse_err': None,
                    'has_bazaar_output_example': False,
                    'has_legacy_output_schema': False,
                    'has_live_schema': False,
                    'max_timeout_seconds': 0,
                    'valid_accept_count': 0,
                    'bad_usdt_domain': False,
                    'declared_payTos': sorted(declared_set),
                    'live_payTos': [],
                    'payto_mismatch': False,
                }
                if best_non402 is None or (best_non402['http_status'] in (404, 405) and e.code not in (404, 405)):
                    best_non402 = cand
                continue

            hdr = (
                e.headers.get('PAYMENT-REQUIRED')
                or e.headers.get('payment-required')
                or e.headers.get('X-PAYMENT-REQUIRED')
                or e.headers.get('x-payment-required')
                or ''
            )
            hdr_bytes = len(hdr.encode('utf-8'))
            decoded, parse_err = decode_payment_required_header(hdr)
            if decoded is None:
                try:
                    body_txt = e.read(16384).decode('utf-8', errors='replace').strip()
                    if body_txt:
                        candidate = json.loads(body_txt)
                        if isinstance(candidate, dict):
                            decoded = candidate
                            parse_err = None
                except Exception:
                    pass

            decl = extract_output_declaration(decoded)
            accepts_list = decoded.get('accepts') if isinstance(decoded, dict) and isinstance(decoded.get('accepts'), list) else []
            valid_accept_count = sum(1 for a in accepts_list if isinstance(a, dict))
            live_paytos, payto_mismatch = has_payto_mismatch(
                declared_paytos,
                accepts_list,
                network='eip155:42220',
            )
            max_timeout = 0
            bad_usdt_domain = False
            for acc in accepts_list:
                if not isinstance(acc, dict):
                    continue
                if isinstance(acc.get('maxTimeoutSeconds'), (int, float)):
                    if int(acc['maxTimeoutSeconds']) > max_timeout:
                        max_timeout = int(acc['maxTimeoutSeconds'])
                if str(acc.get('asset') or '').lower() == '0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e':
                    extra = acc.get('extra') if isinstance(acc.get('extra'), dict) else {}
                    if extra.get('name') != 'Tether USD' or str(extra.get('version')) != '1':
                        bad_usdt_domain = True

            return {
                'url': url,
                'method': method,
                'http_status': 402,
                'outcome': 'valid_402' if valid_accept_count > 0 else 'invalid_402_no_accepts',
                'header_bytes': hdr_bytes,
                'header_overflow_16kb': hdr_bytes > HEADER_BLOCK_BYTES,
                'large_header_8kb': HEADER_WARN_BYTES < hdr_bytes <= HEADER_BLOCK_BYTES,
                'raw_payment_required_header': hdr,
                'decoded_payment_required': decoded,
                'parse_err': parse_err,
                'has_bazaar_output_example': decl['has_bazaar_output_example'],
                'has_legacy_output_schema': decl['has_legacy_output_schema'],
                'has_live_schema': decl['has_output_declaration'],
                'max_timeout_seconds': max_timeout,
                'valid_accept_count': valid_accept_count,
                'bad_usdt_domain': bad_usdt_domain,
                'declared_payTos': sorted(declared_set),
                'live_payTos': live_paytos,
                'payto_mismatch': payto_mismatch,
            }
        except Exception as exc:
            if best_non402 is None:
                best_non402 = {
                    'url': url,
                    'method': method,
                    'http_status': 0,
                    'outcome': 'unreachable',
                    'header_bytes': 0,
                    'header_overflow_16kb': False,
                    'large_header_8kb': False,
                    'raw_payment_required_header': '',
                    'decoded_payment_required': None,
                    'parse_err': str(exc)[:160],
                    'has_bazaar_output_example': False,
                    'has_legacy_output_schema': False,
                    'has_live_schema': False,
                    'max_timeout_seconds': 0,
                    'valid_accept_count': 0,
                    'bad_usdt_domain': False,
                    'declared_payTos': sorted(declared_set),
                    'live_payTos': [],
                    'payto_mismatch': False,
                }
            break

    assert best_non402 is not None
    return best_non402


def summarize_operators(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute both endpoint counts and distinct operator counts (unique hosts & unique payTos)."""
    host_counts: Counter[str] = Counter()
    payto_counts: Counter[str] = Counter()

    for r in results:
        u = r.get('url') or ''
        host = (urllib.parse.urlparse(u).hostname or 'unknown').lower()
        host_counts[host] += 1
        paytos = r.get('live_payTos') or r.get('declared_payTos') or []
        for p in set(paytos):
            payto_counts[p.lower()] += 1

    total = len(results)
    top_hosts = [
        {
            'host': h,
            'endpoints': c,
            'sharePct': round((c / total) * 100, 1) if total else 0.0,
        }
        for h, c in host_counts.most_common(10)
    ]
    return {
        'totalEndpoints': total,
        'uniqueHosts': len(host_counts),
        'uniquePayTos': len(payto_counts),
        'topHosts': top_hosts,
    }


def audit_erc8004_agent(agent_id: int) -> dict[str, Any]:
    sel_owner = keccak(text='ownerOf(uint256)')[:4]
    sel_uri = keccak(text='tokenURI(uint256)')[:4]
    owner_raw = rpc_call(ERC8004_ID, '0x' + (sel_owner + abi_encode(['uint256'], [agent_id])).hex())
    owner = abi_decode(['address'], owner_raw)[0]
    uri_raw = rpc_call(ERC8004_ID, '0x' + (sel_uri + abi_encode(['uint256'], [agent_id])).hex())
    uri = abi_decode(['string'], uri_raw)[0].strip()
    if not uri:
        return {
            'agentId': agent_id,
            'owner': owner,
            'status': 'empty_uri',
            'name': '',
            'has_registration_backref': False,
            'service_count': 0,
            'x402Support': False,
        }
    doc = None
    status = 'ok_http'
    try:
        if uri.startswith('data:application/json;base64,'):
            doc = json.loads(base64.b64decode(uri.split(',', 1)[1]).decode('utf-8'))
            status = 'ok_inline'
        elif uri.startswith('data:application/json,'):
            doc = json.loads(urllib.parse.unquote(uri.split(',', 1)[1]))
            status = 'ok_inline'
        else:
            req = urllib.request.Request(uri, headers={'Accept': 'application/json', 'User-Agent': USER_AGENT})
            with urllib.request.urlopen(req, timeout=12) as r:
                raw = r.read(65536).decode('utf-8', errors='replace').strip()
                if not raw:
                    return {
                        'agentId': agent_id,
                        'owner': owner,
                        'status': 'empty_200',
                        'name': '',
                        'has_registration_backref': False,
                        'service_count': 0,
                        'x402Support': False,
                    }
                doc = json.loads(raw)
    except urllib.error.HTTPError as e:
        return {
            'agentId': agent_id,
            'owner': owner,
            'status': f'http_{e.code}',
            'name': '',
            'has_registration_backref': False,
            'service_count': 0,
            'x402Support': False,
        }
    except json.JSONDecodeError:
        return {
            'agentId': agent_id,
            'owner': owner,
            'status': 'non_json_200',
            'name': '',
            'has_registration_backref': False,
            'service_count': 0,
            'x402Support': False,
        }
    except Exception:
        return {
            'agentId': agent_id,
            'owner': owner,
            'status': 'unreachable',
            'name': '',
            'has_registration_backref': False,
            'service_count': 0,
            'x402Support': False,
        }

    if not isinstance(doc, dict):
        return {
            'agentId': agent_id,
            'owner': owner,
            'status': 'json_not_object',
            'name': '',
            'has_registration_backref': False,
            'service_count': 0,
            'x402Support': False,
        }
    regs = doc.get('registrations') or []
    backref = any(
        isinstance(x, dict)
        and str(x.get('agentId')) == str(agent_id)
        and '42220' in str(x.get('agentRegistry', ''))
        for x in regs
    )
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


def discover_latest_erc8004_agent_id(known_min: int = 10364) -> int:
    """Find the latest minted ERC-8004 agentId on Celo via exponential + binary search on ownerOf()."""
    sel_owner = keccak(text='ownerOf(uint256)')[:4]

    def exists(aid: int) -> bool:
        try:
            rpc_call(ERC8004_ID, '0x' + (sel_owner + abi_encode(['uint256'], [aid])).hex())
            return True
        except Exception:
            return False

    if not exists(known_min):
        return known_min
    lo = known_min
    step = 64
    hi = lo + step
    while exists(hi) and step < 1_000_000:
        lo = hi
        step *= 2
        hi = lo + step
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if exists(mid):
            lo = mid
        else:
            hi = mid
    return lo


def main() -> None:
    parser = argparse.ArgumentParser(description='Live Celo x402 (paginated) + ERC-8004 scanner (v2)')
    parser.add_argument('--out-dir', default=str(Path(__file__).resolve().parent.parent / 'data' / 'raw_epoch2'))
    parser.add_argument('--page-limit', type=int, default=100)
    parser.add_argument('--workers', type=int, default=12)
    parser.add_argument('--agent-start', type=int, default=0, help='Start agentId (0 = auto latest-window)')
    parser.add_argument('--agent-end', type=int, default=0, help='End agentId (0 = auto latest minted)')
    parser.add_argument('--agent-window', type=int, default=100, help='Rolling window size when auto-discovering latest agentId')
    args = parser.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)

    agent_end = args.agent_end
    agent_start = args.agent_start
    if agent_end <= 0:
        agent_end = discover_latest_erc8004_agent_id(10364)
    if agent_start <= 0:
        agent_start = max(1, agent_end - max(1, args.agent_window) + 1)
    print(f'ERC-8004 rolling audit window: {agent_start}..{agent_end}')

    disc = fetch_all_discovery_resources(DISCOVERY_URL, page_limit=args.page_limit)
    targets: list[tuple[str, list[str], Optional[str]]] = []
    for it in disc.get('items', []):
        u = it.get('resource')
        if u:
            targets.append((u, extract_paytos_from_accepts(it.get('accepts')), declared_method(it)))

    x402_res: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [pool.submit(probe_x402, u, paytos, 12, pm) for u, paytos, pm in targets]
        for fut in as_completed(futs):
            x402_res.append(fut.result())
    x402_res.sort(key=lambda x: x['url'])

    agents: list[dict[str, Any]] = []
    for aid in range(agent_start, agent_end + 1):
        try:
            agents.append(audit_erc8004_agent(aid))
        except Exception as e:
            agents.append({
                'agentId': aid,
                'owner': '',
                'status': f'rpc_error:{e}',
                'name': '',
                'has_registration_backref': False,
                'service_count': 0,
                'x402Support': False,
            })

    now = datetime.now(timezone.utc).isoformat()
    op_summary = summarize_operators(x402_res)

    with open(os.path.join(args.out_dir, 'x402_discovery.json'), 'w', encoding='utf-8') as f:
        json.dump(disc, f, ensure_ascii=False, indent=2)
    with open(os.path.join(args.out_dir, 'x402_live_probe.json'), 'w', encoding='utf-8') as f:
        json.dump({
            'probed_at_utc': now,
            'header_thresholds': {'warn_bytes': HEADER_WARN_BYTES, 'block_bytes': HEADER_BLOCK_BYTES},
            'operators': op_summary,
            'results': x402_res,
        }, f, ensure_ascii=False, indent=2)
    with open(os.path.join(args.out_dir, 'erc8004_audit.json'), 'w', encoding='utf-8') as f:
        json.dump({'audited_at_utc': now, 'chain_id': 42220, 'agents': agents}, f, ensure_ascii=False, indent=2)

    print(
        f'LIVE SCAN DONE: x402={len(x402_res)} endpoints '
        f'(uniqueHosts={op_summary["uniqueHosts"]}, uniquePayTos={op_summary["uniquePayTos"]}), '
        f'erc8004={len(agents)} agents -> {args.out_dir}'
    )


if __name__ == '__main__':
    main()
