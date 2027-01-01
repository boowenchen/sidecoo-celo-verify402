"""Unit tests for scanner/scan_celo.py and scanner/build_epoch.py (zero network required)."""
from pathlib import Path
import sys
import unittest
from eth_utils import keccak

SCANNER_DIR = str(Path(__file__).resolve().parent)
if SCANNER_DIR not in sys.path:
    sys.path.insert(0, SCANNER_DIR)

import build_epoch
import scan_celo


class TestScannerAndEpoch2Builder(unittest.TestCase):
    def test_pagination_collects_all_pages_and_deduplicates(self):
        pages = {
            0: {
                'x402Version': 2,
                'pagination': {'total': 5},
                'items': [
                    {'resource': 'https://a.example/1'},
                    {'resource': 'https://a.example/2'},
                ],
            },
            2: {
                'x402Version': 2,
                'pagination': {'total': 5},
                'items': [
                    {'resource': 'https://a.example/2'},  # duplicate across page boundary
                    {'resource': 'https://b.example/3'},
                ],
            },
            4: {
                'x402Version': 2,
                'pagination': {'total': 5},
                'items': [
                    {'resource': 'https://c.example/4'},
                ],
            },
        }

        def fake_fetch(url: str):
            offset = int(url.split('offset=')[1].split('&')[0])
            return pages.get(offset, {'items': []})

        out = scan_celo.fetch_all_discovery_resources(
            base_url='https://api.x402.celo.org/discovery/resources',
            page_limit=2,
            fetch_json=fake_fetch,
        )
        self.assertEqual(out['pagesFetched'], 3)
        self.assertEqual(out['reportedTotal'], 5)
        self.assertEqual(out['totalCollected'], 4)
        self.assertEqual(
            [i['resource'] for i in out['items']],
            ['https://a.example/1', 'https://a.example/2', 'https://b.example/3', 'https://c.example/4'],
        )

    def test_declared_method_reads_metadata_then_bazaar_input(self):
        def bazaar(method):
            return {'extensions': {'bazaar': {'info': {'input': {'type': 'http', 'method': method}}}}}

        self.assertEqual(scan_celo.declared_method(bazaar('POST')), 'POST')
        self.assertEqual(scan_celo.declared_method(bazaar(' post ')), 'POST')
        self.assertEqual(scan_celo.declared_method(bazaar('GET')), 'GET')
        self.assertEqual(scan_celo.declared_method({'metadata': {'method': 'get'}, **bazaar('POST')}), 'GET')
        self.assertEqual(scan_celo.declared_method({'metadata': {'method': ''}, **bazaar('POST')}), 'POST')
        for item in ({}, None, {'metadata': 'x', 'extensions': []}, {'extensions': {'bazaar': None}}, bazaar(1)):
            self.assertIsNone(scan_celo.declared_method(item))

    def test_extract_output_declaration_bazaar_v2_and_legacy(self):
        v2_bazaar = {
            'x402Version': 2,
            'extensions': {
                'bazaar': {
                    'info': {
                        'output': {
                            'type': 'json',
                            'example': {'summary': 'ok', 'score': 95},
                        }
                    }
                }
            },
            'accepts': [{'payTo': '0x1111'}],
        }
        res_v2 = scan_celo.extract_output_declaration(v2_bazaar)
        self.assertTrue(res_v2['has_bazaar_output_example'])
        self.assertFalse(res_v2['has_legacy_output_schema'])
        self.assertTrue(res_v2['has_output_declaration'])

        legacy = {
            'x402Version': 1,
            'accepts': [{'outputSchema': {'type': 'object'}}],
        }
        res_leg = scan_celo.extract_output_declaration(legacy)
        self.assertFalse(res_leg['has_bazaar_output_example'])
        self.assertTrue(res_leg['has_legacy_output_schema'])
        self.assertTrue(res_leg['has_output_declaration'])

        none_decl = {
            'x402Version': 2,
            'extensions': {'bazaar': {'info': {'output': {'type': 'json'}}}},
            'accepts': [{'payTo': '0x1111'}],
        }
        res_none = scan_celo.extract_output_declaration(none_decl)
        self.assertFalse(res_none['has_output_declaration'])

    def test_header_thresholds_and_operator_breakdown_in_epoch2(self):
        probe = {
            'results': [
                # Clean v2 bazaar endpoint with 3,716 B header -> ALLOW
                {
                    'url': 'https://agentguard-brief.onrender.com/market-brief',
                    'http_status': 402,
                    'outcome': 'valid_402',
                    'header_bytes': 3716,
                    'raw_payment_required_header': 'eyJ0ZXN0IjoxfQ==',
                    'has_bazaar_output_example': True,
                    'has_legacy_output_schema': False,
                    'has_live_schema': True,
                    'max_timeout_seconds': 300,
                    'live_payTos': ['0xaaaa'],
                    'payto_mismatch': False,
                },
                # 12,032 B header (8,193..16,384) -> WARN (LARGE_HEADER_8KB), NOT BLOCK!
                {
                    'url': 'https://x402-doctor.fizzl.eu/api/v1/preflight/deep',
                    'http_status': 402,
                    'outcome': 'valid_402',
                    'header_bytes': 12032,
                    'raw_payment_required_header': 'eyJ0ZXN0IjoyfQ==',
                    'has_bazaar_output_example': True,
                    'has_legacy_output_schema': False,
                    'has_live_schema': True,
                    'max_timeout_seconds': 300,
                    'live_payTos': ['0xbbbb'],
                    'payto_mismatch': False,
                },
                # 16,385 B header (> 16,384 B) -> BLOCK (HEADER_OVERFLOW_16KB)
                {
                    'url': 'https://gateway.usebuy.ai/ep-1',
                    'http_status': 402,
                    'outcome': 'valid_402',
                    'header_bytes': 16385,
                    'raw_payment_required_header': 'eyJ0ZXN0IjozfQ==',
                    'has_bazaar_output_example': True,
                    'has_legacy_output_schema': False,
                    'has_live_schema': True,
                    'max_timeout_seconds': 300,
                    'live_payTos': ['0xcccc'],
                    'payto_mismatch': False,
                },
                # Same host gateway.usebuy.ai + payTo mismatch -> BLOCK
                {
                    'url': 'https://gateway.usebuy.ai/ep-2',
                    'http_status': 402,
                    'outcome': 'valid_402',
                    'header_bytes': 2000,
                    'raw_payment_required_header': 'eyJ0ZXN0Ijo0fQ==',
                    'has_bazaar_output_example': False,
                    'has_legacy_output_schema': False,
                    'has_live_schema': False,
                    'max_timeout_seconds': 300,
                    'live_payTos': ['0xcccc'],
                    'payto_mismatch': True,
                },
            ]
        }
        disc = {'items': []}
        erc = {
            'agents': [
                {
                    'agentId': 10072,
                    'owner': '0x1111111111111111111111111111111111111111',
                    'status': 'ok_http',
                    'name': 'Altana',
                    'has_registration_backref': True,
                    'service_count': 2,
                    'x402Support': True,
                }
            ]
        }

        doc = build_epoch.build_epoch_document(2, probe, disc, erc, generated_at_utc='2026-12-24T00:00:00Z')
        by_target = {
            (e['record'].get('target') or f"agent:{e['record']['agentId']}"): e
            for e in doc['entries']
        }

        # Verify verdicts & flags
        self.assertEqual(by_target['https://agentguard-brief.onrender.com/market-brief']['record']['verdict'], build_epoch.VERDICT_ALLOW)
        self.assertEqual(by_target['https://x402-doctor.fizzl.eu/api/v1/preflight/deep']['record']['verdict'], build_epoch.VERDICT_WARN)
        self.assertEqual(by_target['https://x402-doctor.fizzl.eu/api/v1/preflight/deep']['record']['riskFlags'], build_epoch.FLAG_LARGE_HEADER_8KB)
        self.assertEqual(by_target['https://gateway.usebuy.ai/ep-1']['record']['verdict'], build_epoch.VERDICT_BLOCK)
        self.assertEqual(by_target['https://gateway.usebuy.ai/ep-1']['record']['riskFlags'], build_epoch.FLAG_HEADER_OVERFLOW_16KB)
        self.assertEqual(by_target['https://gateway.usebuy.ai/ep-2']['record']['verdict'], build_epoch.VERDICT_BLOCK)
        self.assertTrue(by_target['https://gateway.usebuy.ai/ep-2']['record']['riskFlags'] & build_epoch.FLAG_PAYTO_MISMATCH)

        # Operator separation: 4 endpoints across 3 distinct hosts and 3 distinct payTos
        s = doc['summary']
        self.assertEqual(s['x402Endpoints'], 4)
        self.assertEqual(s['uniqueX402Hosts'], 3)
        self.assertEqual(s['uniqueX402PayTos'], 3)
        self.assertEqual(s['topOperators'][0]['host'], 'gateway.usebuy.ai')
        self.assertEqual(s['topOperators'][0]['endpoints'], 2)
        self.assertEqual(s['x402Highlights']['headerOverflowGt16KB'], 1)
        self.assertEqual(s['x402Highlights']['largeHeader8KBto16KB'], 1)
        self.assertEqual(s['x402Highlights']['payToMismatch'], 1)
        self.assertEqual(s['x402Highlights']['bazaarOutputExampleCount'], 3)

        # Every entry verifies against the Merkle root
        for e in doc['entries']:
            self.assertTrue(build_epoch.verify_local(doc['merkleRoot'], e['digest'], e['proof']))

    def test_abi_leaf_digest_matches_solidity_reference_vector(self):
        # Reference vector shared with Verify402EscrowGuard.t.sol
        digest = build_epoch.compute_abi_leaf_digest(
            kind_id=1,
            chain_id=42220,
            epoch_id=2,
            target_hash=keccak(b'https://agentguard-brief.onrender.com/market-brief'),
            verdict=1,
            risk_flags=0,
            evidence_hash=keccak(b'canonical-json-clean'),
        )
        self.assertEqual(len(digest), 32)
        # Exact cross-language vector asserted in contracts/test/Verify402EscrowGuard.t.sol
        self.assertEqual(
            '0x' + digest.hex(),
            '0xf716f92aa8ae98b4406965ab5788e414accc0345decb85414cd36f4fee8f4f61',
        )

    def test_multichain_payto_comparison_scopes_to_celo_network(self):
        # Multi-chain endpoint matching Celo payTo while listing Solana/Base/XRPL payTos is NOT a mismatch.
        live_accepts = [
            {'network': 'eip155:8453', 'payTo': '0xC0A4dAA04DEd9c54D1239507B5A5E645761ef488'},
            {'network': 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'payTo': 'ATWJ82T8nRdQwZnaysB68N5EpaSvLRsQP4h6eWmaJBH9'},
            {'network': 'eip155:42220', 'payTo': '0x6B0F4651eD42893ab58139938175E4a69f175F25'},
        ]
        paytos, mismatch = scan_celo.has_payto_mismatch(['0x6b0f4651ed42893ab58139938175e4a69f175f25'], live_accepts)
        self.assertEqual(paytos, ['0x6b0f4651ed42893ab58139938175e4a69f175f25'])
        self.assertFalse(mismatch)

        # True mismatch on Celo network itself must still flag mismatch.
        bad_accepts = [
            {'network': 'eip155:42220', 'payTo': '0x000000000000000000000000000000000000dead'},
        ]
        _, bad_mismatch = scan_celo.has_payto_mismatch(['0x6b0f4651ed42893ab58139938175e4a69f175f25'], bad_accepts)
        self.assertTrue(bad_mismatch)


if __name__ == '__main__':
    unittest.main()
