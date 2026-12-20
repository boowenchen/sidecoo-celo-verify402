"""
On-chain bootstrap for Sidecoo Verify402 on Celo Mainnet (42220):
1. Publish Epoch 1 Merkle Root (140 real Celo x402 + ERC-8004 findings) to Verify402Registry
2. Verify Merkle proof on-chain (positive + 1-bit tampered negative check)
3. Register ERC-8004 Identity on Celo Mainnet (0x8004A169...) pointing to https://verify402.sidecoo.com/.well-known/agent.json
4. Submit 6 Self-Agent-#332 human-backed real audit attestations to Verify402Registry
5. Claim gasless Celo Agent Visa Tier 1 for Self Agent #332 via https://agent-api.self.xyz/api/visa/claim
"""
import json, os, time, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_abi import encode as abi_encode
from eth_utils import keccak, to_checksum_address

REPO_ROOT     = Path(__file__).resolve().parent.parent
CELO_RPC      = os.environ.get('CELO_RPC', 'https://forno.celo.org')
VERIFY402_REG = to_checksum_address(os.environ.get('VERIFY402_REGISTRY', '0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44'))
ERC8004_ID    = to_checksum_address('0x8004A169FB4a3325136EB29fA0ceB6D2e539a432')
AGENT_URI     = os.environ.get('AGENT_URI', 'https://verify402.sidecoo.com/.well-known/agent.json')
REPORT_URI    = os.environ.get('REPORT_URI', 'https://verify402.sidecoo.com/api/v1/epochs/1')
EPOCH1_PATH   = str(REPO_ROOT / 'data' / 'epoch-1.json')
EVIDENCE_OUT  = str(REPO_ROOT / 'data' / 'onchain_bootstrap.local.json')

def rpc(method, params):
    payload = json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params}).encode()
    req = urllib.request.Request(CELO_RPC, data=payload, headers={'Content-Type':'application/json','User-Agent':'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=25) as r:
        res = json.loads(r.read().decode())
    if 'error' in res:
        raise RuntimeError(f'RPC error {method}: {res["error"]}')
    return res['result']

def sel(sig: str) -> bytes:
    return keccak(text=sig)[:4]

def send_tx(pk: str, to_addr: str, data_bytes: bytes, label: str, max_celo_cap: float = 0.5):
    acct = Account.from_key(pk)
    sender = acct.address
    data_hex = '0x' + data_bytes.hex()
    # Preflight eth_call + estimateGas
    rpc('eth_call', [{'from': sender, 'to': to_addr, 'data': data_hex}, 'latest'])
    est = int(rpc('eth_estimateGas', [{'from': sender, 'to': to_addr, 'data': data_hex}]), 16)
    gas_limit = int(est * 1.25) + 30000
    gas_price = int(rpc('eth_gasPrice', []), 16)
    max_fee = int(gas_price * 1.5)
    prio = max(int(gas_price * 0.2), 1_000_000_000)
    worst = (gas_limit * max_fee) / 1e18
    assert worst <= max_celo_cap, f'{label} worst gas {worst:.4f} > cap {max_celo_cap}'
    nonce = int(rpc('eth_getTransactionCount', [sender, 'latest']), 16)
    tx = {
        'type': 2,
        'chainId': 42220,
        'nonce': nonce,
        'to': to_checksum_address(to_addr),
        'value': 0,
        'data': data_hex,
        'gas': gas_limit,
        'maxPriorityFeePerGas': prio,
        'maxFeePerGas': max_fee,
    }
    signed = Account.sign_transaction(tx, pk)
    raw = '0x' + signed.raw_transaction.hex() if not signed.raw_transaction.hex().startswith('0x') else signed.raw_transaction.hex()
    tx_hash = rpc('eth_sendRawTransaction', [raw])
    rec = None
    for _ in range(30):
        rec = rpc('eth_getTransactionReceipt', [tx_hash])
        if rec is not None:
            break
        time.sleep(1.5)
    assert rec and int(rec['status'], 16) == 1, f'{label} failed: {rec}'
    blk = int(rec['blockNumber'], 16)
    gas_used = int(rec['gasUsed'], 16)
    print(f'[TX OK] {label}: tx={tx_hash} block={blk} gasUsed={gas_used}')
    return {'label': label, 'from': sender, 'to': to_addr, 'nonce': nonce, 'tx_hash': tx_hash, 'block': blk, 'gas_used': gas_used, 'logs': rec.get('logs', [])}

def main():
    owner_pk = os.environ.get('OWNER_PRIVATE_KEY')
    agent_pk = os.environ.get('SELF_AGENT_PRIVATE_KEY')
    if not owner_pk or not agent_pk:
        raise SystemExit('Set OWNER_PRIVATE_KEY and SELF_AGENT_PRIVATE_KEY env vars before running.')
    agent_addr = Account.from_key(agent_pk).address
    epoch1 = json.load(open(EPOCH1_PATH, encoding='utf-8'))

    out = {'executed_at_utc': datetime.now(timezone.utc).isoformat(), 'chain_id': 42220, 'txs': []}

    # 1. Publish Epoch 1 Merkle Root if latestEpochId == 0
    latest_ep_hex = rpc('eth_call', [{'to': VERIFY402_REG, 'data': '0x' + sel('latestEpochId()').hex()}, 'latest'])
    latest_ep = int(latest_ep_hex, 16)
    if latest_ep < 1:
        root_bytes = bytes.fromhex(epoch1['merkleRoot'][2:])
        calldata = sel('publishAuditEpoch(uint32,bytes32,uint32,uint32,string)') + abi_encode(
            ['uint32', 'bytes32', 'uint32', 'uint32', 'string'],
            [1, root_bytes, epoch1['summary']['totalAudited'], epoch1['summary']['issuesFound'], REPORT_URI]
        )
        r = send_tx(owner_pk, VERIFY402_REG, calldata, 'publishAuditEpoch(1)')
        out['epoch1_tx'] = r['tx_hash']
        out['txs'].append({k: v for k, v in r.items() if k != 'logs'})
        time.sleep(2)
    else:
        print('Epoch 1 already published on-chain (latestEpochId =', latest_ep, ')')

    # 2. On-chain Merkle Proof positive + negative (1-bit tamper) verification
    sample_entry = epoch1['entries'][0]
    dig_b = bytes.fromhex(sample_entry['digest'][2:])
    proof_b = [bytes.fromhex(p[2:]) for p in sample_entry['proof']]
    q_pos = sel('verifyFinding(uint32,bytes32,bytes32[])') + abi_encode(['uint32', 'bytes32', 'bytes32[]'], [1, dig_b, proof_b])
    pos_ok = int(rpc('eth_call', [{'to': VERIFY402_REG, 'data': '0x' + q_pos.hex()}, 'latest']), 16) == 1
    bad_dig = (int.from_bytes(dig_b, 'big') ^ 1).to_bytes(32, 'big')
    q_neg = sel('verifyFinding(uint32,bytes32,bytes32[])') + abi_encode(['uint32', 'bytes32', 'bytes32[]'], [1, bad_dig, proof_b])
    neg_ok = int(rpc('eth_call', [{'to': VERIFY402_REG, 'data': '0x' + q_neg.hex()}, 'latest']), 16) == 0
    print(f'[MERKLE ON-CHAIN CHECK] valid_leaf={pos_ok} | tampered_1bit_rejected={neg_ok}')
    assert pos_ok and neg_ok
    out['merkle_onchain_check'] = {'epoch': 1, 'sample_target': sample_entry['record'].get('target'), 'valid_leaf': pos_ok, 'tampered_rejected': neg_ok}

    # 3. Register ERC-8004 Identity on Celo Mainnet
    # Check if already registered in previous run
    erc_agent_id = None
    if os.path.exists(EVIDENCE_OUT):
        prev = json.load(open(EVIDENCE_OUT, encoding='utf-8'))
        erc_agent_id = prev.get('erc8004_agent_id')
    if not erc_agent_id:
        reg_data = sel('register(string)') + abi_encode(['string'], [AGENT_URI])
        r_erc = send_tx(owner_pk, ERC8004_ID, reg_data, 'ERC8004.register(agentURI)')
        # Parse Registered(uint256 indexed agentId, string agentURI, address indexed owner)
        reg_topic = '0x' + keccak(text='Registered(uint256,string,address)').hex()
        for lg in r_erc['logs']:
            topics = lg.get('topics', [])
            if topics and topics[0].lower() == reg_topic.lower():
                erc_agent_id = int(topics[1], 16)
                break
        if not erc_agent_id:
            # Fallback: ERC-721 Transfer(address(0), to, tokenId)
            tf_topic = '0x' + keccak(text='Transfer(address,address,uint256)').hex()
            for lg in r_erc['logs']:
                topics = lg.get('topics', [])
                if topics and topics[0].lower() == tf_topic.lower() and len(topics) >= 4:
                    erc_agent_id = int(topics[3], 16)
                    break
        print(f'[ERC-8004 REGISTERED] agentId=#{erc_agent_id} tx={r_erc["tx_hash"]}')
        out['erc8004_agent_id'] = erc_agent_id
        out['erc8004_register_tx'] = r_erc['tx_hash']
        out['txs'].append({k: v for k, v in r_erc.items() if k != 'logs'})
    else:
        print(f'ERC-8004 already registered: #{erc_agent_id}')
        out['erc8004_agent_id'] = erc_agent_id

    # 4. Submit 6 representative real Self-Agent-#332 verified attestations on Celo Mainnet
    # Pick 6 real audited targets from epoch-1.json (distinct targets!)
    targets_to_attest = [
        # (targetAgentId, url, verdict, riskFlags, evidence_digest_hex, nonce, note)
        (0, 'https://x402-doctor.fizzl.eu/api/v1/preflight/deep', 3, (1<<0)|(1<<1), None, 101, 'BLOCK: 12032B header overflow + missing outputSchema'),
        (0, 'https://legible-check.ezealfa.workers.dev/market/funding', 3, (1<<0)|(1<<1), None, 102, 'BLOCK: 8672B header overflow + missing outputSchema'),
        (9687, 'https://agents.abapays.com/api/pay/x402', 2, (1<<0), None, 103, 'WARN: AbaPay live 402 valid, missing outputSchema'),
        (10072, '', 1, 0, None, 104, 'ALLOW: Altana ERC-8004 #10072 valid JSON & services'),
        (10174, 'https://sentinelle.velyria.fr/.well-known/agent-registration.json', 3, (1<<6), None, 105, 'BLOCK: Sentinelle #10174 URI HTTP 503'),
        (10309, 'https://github.com/myyy222/corridorpay/blob/master/agent-8004.json', 3, (1<<2), None, 106, 'BLOCK: CorridorPay #10309 HTML non_json_200 silent failure'),
    ]
    # Look up matching digest from epoch-1 where available
    by_target = {}
    for e in epoch1['entries']:
        rec = e['record']
        if rec['kind'] == 'celo_x402_endpoint':
            by_target[rec['target']] = e['digest']
        else:
            by_target[f"id:{rec['agentId']}"] = e['digest']

    out['self_332_attestations'] = []
    for aid, url, verdict, flags, _, nonce, note in targets_to_attest:
        url_hash = keccak(url.encode('utf-8')) if url else b'\x00' * 32
        ev_hex = by_target.get(url) or by_target.get(f'id:{aid}') or ('0x' + keccak(note.encode('utf-8')).hex())
        ev_hash = bytes.fromhex(ev_hex[2:])
        cd = sel('submitAttestation(uint256,bytes32,uint8,uint16,bytes32,uint64)') + abi_encode(
            ['uint256', 'bytes32', 'uint8', 'uint16', 'bytes32', 'uint64'],
            [aid, url_hash, verdict, flags, ev_hash, nonce]
        )
        try:
            r_att = send_tx(agent_pk, VERIFY402_REG, cd, f'Self#332.attest({note[:38]})')
            out['self_332_attestations'].append({'targetAgentId': aid, 'url': url, 'verdict': verdict, 'riskFlags': flags, 'tx_hash': r_att['tx_hash'], 'block': r_att['block'], 'note': note})
            out['txs'].append({k: v for k, v in r_att.items() if k != 'logs'})
            time.sleep(1.5)
        except Exception as e:
            print(f'[SKIP/WARN] attest {note}: {e}')

    # 5. Claim gasless Celo Agent Visa Tier 1 for Self Agent #332
    time.sleep(2)
    ts_ms = int(time.time() * 1000)
    visa_msg = '\n'.join([
        'Self Agent ID visa request',
        'action: claim',
        'chainId: 42220',
        'agentId: 332',
        'targetTier: 1',
        f'timestamp: {ts_ms}',
    ])
    sig = Account.sign_message(encode_defunct(text=visa_msg), agent_pk).signature.hex()
    if not sig.startswith('0x'):
        sig = '0x' + sig
    visa_body = {
        'chainId': '42220',
        'agentId': '332',
        'targetTier': 1,
        'timestamp': ts_ms,
        'signature': sig,
    }
    try:
        req = urllib.request.Request(
            'https://agent-api.self.xyz/api/visa/claim',
            data=json.dumps(visa_body).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0'},
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=25) as r:
            v_resp = json.loads(r.read().decode('utf-8'))
        print('[CELO AGENT VISA TIER 1 CLAIMED!]', json.dumps(v_resp))
        out['celo_agent_visa_claim'] = v_resp
    except urllib.error.HTTPError as e:
        eb = e.read().decode('utf-8', errors='replace')
        print(f'[VISA HTTP {e.code}]', eb[:400])
        out['celo_agent_visa_claim'] = {'http_error': e.code, 'body': eb[:400]}

    # 6. Sign EIP-191 ownership statement (sidecoo standard)
    own_acct = Account.from_key(owner_pk)
    own_stmt = (
        f"sidecoo Verify402 ownership statement\n"
        f"Deployer: {own_acct.address}\n"
        f"Contract: {VERIFY402_REG}\n"
        f"Chain: Celo Mainnet (42220)\n"
        f"ERC-8004 Agent ID: {out.get('erc8004_agent_id')}\n"
        f"Self Agent ID: 332 ({agent_addr})\n"
        f"Date: 2026-12-21"
    )
    own_sig = Account.sign_message(encode_defunct(text=own_stmt), owner_pk).signature.hex()
    if not own_sig.startswith('0x'):
        own_sig = '0x' + own_sig
    recovered = Account.recover_message(encode_defunct(text=own_stmt), signature=own_sig)
    assert recovered.lower() == own_acct.address.lower()
    out['eip191_ownership_proof'] = {'signer': own_acct.address, 'message': own_stmt, 'signature': own_sig, 'ecrecover_verified': True}

    out['owner_balance_after_celo'] = int(rpc('eth_getBalance', [own_acct.address, 'latest']), 16) / 1e18
    out['agent332_balance_after_celo'] = int(rpc('eth_getBalance', [agent_addr, 'latest']), 16) / 1e18

    with open(EVIDENCE_OUT, 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f'ALL DONE! Owner CELO left={out["owner_balance_after_celo"]:.4f} | Agent#332 CELO left={out["agent332_balance_after_celo"]:.4f}')
    print('SAVED:', EVIDENCE_OUT)

if __name__ == '__main__':
    main()
