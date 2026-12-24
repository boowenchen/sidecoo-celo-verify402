// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Verify402Registry} from "../src/Verify402Registry.sol";
import {Verify402EscrowGuard} from "../examples/Verify402EscrowGuard.sol";
import {MockERC8004Identity, MockSelfRegistry} from "./Verify402Registry.t.sol";

interface VmEscrow {
    function prank(address) external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function chainId(uint256) external;
    function expectRevert(bytes4) external;
}

contract Verify402EscrowGuardTest {
    VmEscrow constant vm = VmEscrow(address(uint160(uint256(keccak256("hevm cheat code")))));

    Verify402Registry epochReg;
    Verify402EscrowGuard guard;

    address constant BUYER  = address(0xB01);
    address constant SELLER_CLEAN = address(0x5E11);
    address constant SELLER_BLOCKED = address(0x5E22);
    address constant OFFICIAL_PROV = address(0x4b036aFD959B457A208F676cf44Ea3ef73Ea3E3d);

    uint32 constant EPOCH_2 = 2;
    uint64 constant EPOCH_PUBLISHED_AT = 1_766_534_400;
    uint64 constant MAX_EPOCH_AGE = 14 days;

    Verify402EscrowGuard.FindingLeaf cleanLeaf;
    Verify402EscrowGuard.FindingLeaf warnLeaf;
    Verify402EscrowGuard.FindingLeaf blockedLeaf;
    Verify402EscrowGuard.FindingLeaf agentLeaf;

    bytes32[] proofClean;
    bytes32[] proofWarn;
    bytes32[] proofBlocked;
    bytes32[] proofAgent;

    function _hashLeaf(bytes32 d) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), d));
    }

    function _hashNode(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(uint8(0x01), a, b))
            : keccak256(abi.encodePacked(uint8(0x01), b, a));
    }

    function setUp() public {
        vm.chainId(42220);
        vm.warp(EPOCH_PUBLISHED_AT);

        MockERC8004Identity idReg = new MockERC8004Identity();
        MockSelfRegistry selfReg = new MockSelfRegistry(OFFICIAL_PROV);
        epochReg = new Verify402Registry(address(idReg), address(selfReg));
        guard = new Verify402EscrowGuard(address(epochReg));

        cleanLeaf = Verify402EscrowGuard.FindingLeaf({
            kind: guard.KIND_X402_ENDPOINT(),
            chainId: 42220,
            epochId: EPOCH_2,
            targetHash: keccak256(bytes("https://agentguard-brief.onrender.com/market-brief")),
            verdict: guard.VERDICT_ALLOW(),
            riskFlags: 0,
            evidenceHash: keccak256("canonical-json-clean")
        });

        warnLeaf = Verify402EscrowGuard.FindingLeaf({
            kind: guard.KIND_X402_ENDPOINT(),
            chainId: 42220,
            epochId: EPOCH_2,
            targetHash: keccak256(bytes("https://x402-doctor.fizzl.eu/api/v1/preflight/deep")),
            verdict: guard.VERDICT_WARN(),
            riskFlags: uint16(1 << 8), // LARGE_HEADER_8KB (12,032 B -> WARN, not BLOCK)
            evidenceHash: keccak256("canonical-json-warn")
        });

        blockedLeaf = Verify402EscrowGuard.FindingLeaf({
            kind: guard.KIND_X402_ENDPOINT(),
            chainId: 42220,
            epochId: EPOCH_2,
            targetHash: keccak256(bytes("https://broken.seller.example/pay")),
            verdict: guard.VERDICT_BLOCK(),
            riskFlags: uint16(1 << 1), // HEADER_OVERFLOW_16KB (> 16,384 B)
            evidenceHash: keccak256("canonical-json-blocked")
        });

        agentLeaf = Verify402EscrowGuard.FindingLeaf({
            kind: guard.KIND_ERC8004_AGENT(),
            chainId: 42220,
            epochId: EPOCH_2,
            targetHash: bytes32(uint256(10072)),
            verdict: guard.VERDICT_ALLOW(),
            riskFlags: 0,
            evidenceHash: keccak256("canonical-json-agent-10072")
        });

        bytes32 l0 = _hashLeaf(guard.computeLeafDigest(cleanLeaf));
        bytes32 l1 = _hashLeaf(guard.computeLeafDigest(warnLeaf));
        bytes32 l2 = _hashLeaf(guard.computeLeafDigest(blockedLeaf));
        bytes32 l3 = _hashLeaf(guard.computeLeafDigest(agentLeaf));

        bytes32 n01 = _hashNode(l0, l1);
        bytes32 n23 = _hashNode(l2, l3);
        bytes32 root = _hashNode(n01, n23);

        epochReg.publishAuditEpoch(EPOCH_2, root, 4, 2, "https://verify402.sidecoo.com/api/v1/epochs/2");

        proofClean = new bytes32[](2);
        proofClean[0] = l1;
        proofClean[1] = n23;

        proofWarn = new bytes32[](2);
        proofWarn[0] = l0;
        proofWarn[1] = n23;

        proofBlocked = new bytes32[](2);
        proofBlocked[0] = l3;
        proofBlocked[1] = n01;

        proofAgent = new bytes32[](2);
        proofAgent[0] = l2;
        proofAgent[1] = n01;

        vm.deal(BUYER, 10 ether);
    }

    function testAllowsCleanSellerRelease() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_CLEAN,
            kind,
            cleanLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 3 days)
        );

        uint256 balBefore = SELLER_CLEAN.balance;
        guard.releaseWithProof(orderId, cleanLeaf, proofClean);
        assert(SELLER_CLEAN.balance == balBefore + 1 ether);
    }

    function testBlocksFlaggedSeller() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 warnV = guard.VERDICT_WARN();
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_BLOCKED,
            kind,
            blockedLeaf.targetHash,
            warnV, // Even WARN-tolerant buyers never accept BLOCK
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 3 days)
        );

        vm.expectRevert(Verify402EscrowGuard.VerdictNotAllowed.selector);
        guard.releaseWithProof(orderId, blockedLeaf, proofBlocked);
    }

    function testRejectsAnotherSellersValidAllowProof() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();
        // Escrow is locked to SELLER_BLOCKED's targetHash.
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_BLOCKED,
            kind,
            blockedLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 3 days)
        );

        // Attacker tries to present SELLER_CLEAN's legitimate ALLOW leaf + proof -> MUST revert TargetMismatch.
        vm.expectRevert(Verify402EscrowGuard.TargetMismatch.selector);
        guard.releaseWithProof(orderId, cleanLeaf, proofClean);
    }

    function testRejectsForgedVerdictOnBlockedTarget() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_BLOCKED,
            kind,
            blockedLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 3 days)
        );

        // Attacker flips verdict in struct from BLOCK -> ALLOW while keeping targetHash -> Merkle proof fails.
        Verify402EscrowGuard.FindingLeaf memory forged = blockedLeaf;
        forged.verdict = allowV;

        vm.expectRevert(Verify402EscrowGuard.InvalidMerkleProof.selector);
        guard.releaseWithProof(orderId, forged, proofBlocked);
    }

    function testRejectsStaleEpoch() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_CLEAN,
            kind,
            cleanLeaf.targetHash,
            allowV,
            7 days,
            uint64(block.timestamp + 30 days)
        );

        // Fast-forward past maxEpochAge (7 days)
        vm.warp(EPOCH_PUBLISHED_AT + 7 days + 1);
        vm.expectRevert(Verify402EscrowGuard.EpochExpired.selector);
        guard.releaseWithProof(orderId, cleanLeaf, proofClean);
    }

    function testRejectsWrongChainId() public {
        Verify402EscrowGuard.FindingLeaf memory wrongChain = cleanLeaf;
        wrongChain.chainId = 1; // Ethereum mainnet instead of Celo 42220
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();

        vm.expectRevert(Verify402EscrowGuard.WrongChainId.selector);
        guard.verifyTargetVerdict(
            kind,
            cleanLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            wrongChain,
            proofClean
        );
    }

    function testRejectsTamperedProof() public {
        bytes32[] memory badProof = new bytes32[](2);
        badProof[0] = bytes32(uint256(proofClean[0]) ^ 1);
        badProof[1] = proofClean[1];
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();

        vm.expectRevert(Verify402EscrowGuard.InvalidMerkleProof.selector);
        guard.verifyTargetVerdict(
            kind,
            cleanLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            cleanLeaf,
            badProof
        );
    }

    function testSupportsErc8004AgentTarget() public view {
        bytes32 dig = guard.verifyTargetVerdict(
            guard.KIND_ERC8004_AGENT(),
            guard.computeAgentTargetHash(10072),
            guard.VERDICT_ALLOW(),
            MAX_EPOCH_AGE,
            agentLeaf,
            proofAgent
        );
        assert(dig == guard.computeLeafDigest(agentLeaf));
    }

    function testBuyerRefundAfterExpiry() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 allowV = guard.VERDICT_ALLOW();
        vm.prank(BUYER);
        uint256 orderId = guard.createEscrow{value: 1 ether}(
            SELLER_BLOCKED,
            kind,
            blockedLeaf.targetHash,
            allowV,
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 1 days)
        );

        vm.warp(block.timestamp + 1 days + 1);
        uint256 balBefore = BUYER.balance;
        guard.refundExpired(orderId);
        assert(BUYER.balance == balBefore + 1 ether);
    }

    function testCrossLanguageDigestMatchesPythonBuilder() public view {
        // Exact vector produced by scanner/build_epoch.py::compute_abi_leaf_digest
        bytes32 expected = 0xf716f92aa8ae98b4406965ab5788e414accc0345decb85414cd36f4fee8f4f61;
        assert(guard.computeLeafDigest(cleanLeaf) == expected);
    }

    function testCannotConfigureBlockAsMaxAllowedVerdict() public {
        uint8 kind = guard.KIND_X402_ENDPOINT();
        uint8 blockV = guard.VERDICT_BLOCK();
        vm.prank(BUYER);
        vm.expectRevert(Verify402EscrowGuard.InvalidMaxVerdict.selector);
        guard.createEscrow{value: 1 ether}(
            SELLER_CLEAN,
            kind,
            cleanLeaf.targetHash,
            blockV,
            MAX_EPOCH_AGE,
            uint64(block.timestamp + 1 days)
        );
    }
}
