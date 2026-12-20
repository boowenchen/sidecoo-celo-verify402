// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Verify402Registry} from "../src/Verify402Registry.sol";
import {ISelfAgentRegistry} from "../src/interfaces/ISelfAgentRegistry.sol";
import {IERC8004Identity} from "../src/interfaces/IERC8004Identity.sol";

// Minimal Foundry VM interface (zero external forge-std dependency needed)
interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function warp(uint256) external;
    function expectRevert(bytes4) external;
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
}

contract MockERC8004Identity is IERC8004Identity {
    mapping(uint256 => address) public owners;
    mapping(uint256 => address) public wallets;
    mapping(uint256 => string) public uris;

    function setAgent(uint256 id, address o, address w, string calldata u) external {
        owners[id] = o;
        wallets[id] = w;
        uris[id] = u;
    }

    function ownerOf(uint256 tokenId) external view returns (address) {
        address o = owners[tokenId];
        require(o != address(0), "nonexistent");
        return o;
    }

    function getAgentWallet(uint256 agentId) external view returns (address) {
        return wallets[agentId];
    }

    function tokenURI(uint256 tokenId) external view returns (string memory) {
        return uris[tokenId];
    }
}

contract MockSelfRegistry is ISelfAgentRegistry {
    address public immutable selfProofProvider;
    mapping(bytes32 => bool) public verified;
    mapping(bytes32 => uint256) public ids;
    mapping(uint256 => bool) public fresh;
    mapping(uint256 => address) public providers;
    mapping(uint256 => uint256) public nullifiers;

    constructor(address provider_) {
        selfProofProvider = provider_;
    }

    function setSelfAgent(address addr, uint256 id, bool isVer, bool isFr, address prov, uint256 nullifier) external {
        bytes32 k = bytes32(uint256(uint160(addr)));
        verified[k] = isVer;
        ids[k] = id;
        fresh[id] = isFr;
        providers[id] = prov;
        nullifiers[id] = nullifier;
    }

    function isVerifiedAgent(bytes32 agentKey) external view returns (bool) { return verified[agentKey]; }
    function getAgentId(bytes32 agentKey) external view returns (uint256) { return ids[agentKey]; }
    function isProofFresh(uint256 agentId) external view returns (bool) { return fresh[agentId]; }
    function proofExpiresAt(uint256) external pure returns (uint256) { return type(uint256).max; }
    function getProofProvider(uint256 agentId) external view returns (address) { return providers[agentId]; }
    function getHumanNullifier(uint256 agentId) external view returns (uint256) { return nullifiers[agentId]; }
    function getAgentCountForHuman(uint256) external pure returns (uint256) { return 1; }
    function sameHuman(uint256 a, uint256 b) external view returns (bool) {
        return nullifiers[a] != 0 && nullifiers[a] == nullifiers[b];
    }
}

contract Verify402RegistryTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockERC8004Identity idReg;
    MockSelfRegistry selfReg;
    Verify402Registry reg;

    address constant OFFICIAL_PROV = address(0x4b036aFD959B457A208F676cf44Ea3ef73Ea3E3d);
    address constant ALICE_AGENT_1 = address(0xA11CE1);
    address constant ALICE_AGENT_2 = address(0xA11CE2);
    address constant BOB_ANON      = address(0xB0B);
    address constant TARGET_OWNER  = address(0xDEAD1);
    address constant TARGET_WALLET = address(0xDEAD2);
    uint256 constant ALICE_NULLIFIER = 777777;

    function setUp() public {
        vm.warp(1_766_275_200);
        idReg = new MockERC8004Identity();
        selfReg = new MockSelfRegistry(OFFICIAL_PROV);
        reg = new Verify402Registry(address(idReg), address(selfReg));

        idReg.setAgent(10072, TARGET_OWNER, TARGET_WALLET, "https://altana.network/agent.json");
        selfReg.setSelfAgent(ALICE_AGENT_1, 332, true, true, OFFICIAL_PROV, ALICE_NULLIFIER);
        selfReg.setSelfAgent(ALICE_AGENT_2, 333, true, true, OFFICIAL_PROV, ALICE_NULLIFIER);
    }

    function _hashNode(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(uint8(0x01), a, b))
            : keccak256(abi.encodePacked(uint8(0x01), b, a));
    }

    function _hashLeaf(bytes32 d) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), d));
    }

    function testMerklePublishAndVerifyAndTamperFails() public {
        bytes32 d0 = keccak256("endpoint-0:missing_schema");
        bytes32 d1 = keccak256("endpoint-1:header_overflow_12032B");
        bytes32 d2 = keccak256("endpoint-2:non_json_200");
        bytes32 d3 = keccak256("endpoint-3:ok");

        bytes32 l0 = _hashLeaf(d0);
        bytes32 l1 = _hashLeaf(d1);
        bytes32 l2 = _hashLeaf(d2);
        bytes32 l3 = _hashLeaf(d3);

        bytes32 n01 = _hashNode(l0, l1);
        bytes32 n23 = _hashNode(l2, l3);
        bytes32 root = _hashNode(n01, n23);

        reg.publishAuditEpoch(1, root, 32, 32, "https://boowenchen.github.io/sidecoo-celo-verify402/epochs/1.json");
        assert(reg.latestEpochId() == 1);
        assert(reg.totalEpochsPublished() == 1);

        bytes32[] memory proof1 = new bytes32[](2);
        proof1[0] = l0;
        proof1[1] = n23;
        assert(reg.verifyFinding(1, d1, proof1) == true);

        // Fault injection: flip 1 bit of leaf digest -> must return false
        bytes32 tampered = bytes32(uint256(d1) ^ 1);
        assert(reg.verifyFinding(1, tampered, proof1) == false);

        // Fault injection: non-existent epoch -> false
        assert(reg.verifyFinding(99, d1, proof1) == false);

        // Fault injection: overwriting published epoch must revert
        vm.expectRevert(Verify402Registry.EpochAlreadyPublished.selector);
        reg.publishAuditEpoch(1, root, 32, 32, "https://overwrite.example");
    }

    function testUnauthorizedPublisherReverts() public {
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402Registry.NotPublisher.selector);
        reg.publishAuditEpoch(2, keccak256("x"), 1, 0, "https://evil.example");
    }

    function testAntiFrontrunSenderBoundId() public {
        bytes32 urlH = keccak256("https://x402-doctor.fizzl.eu/api/v1/preflight/deep");
        bytes32 evH  = keccak256("evidence-json-v1");
        uint8 vWarn = reg.VERDICT_WARN();
        uint8 vBlock = reg.VERDICT_BLOCK();
        uint16 fOverflow = reg.FLAG_HEADER_OVERFLOW_8KB();

        // Bob tries to front-run Alice with identical target, evidence and nonce=1
        vm.prank(BOB_ANON);
        bytes32 bobId = reg.submitAttestation(10072, urlH, vWarn, fOverflow, evH, 1);

        // Alice's submission with the SAME nonce=1 MUST succeed because attestationId binds msg.sender
        vm.prank(ALICE_AGENT_1);
        bytes32 aliceId = reg.submitAttestation(10072, urlH, vBlock, fOverflow, evH, 1);

        assert(bobId != aliceId);
        (,,,,,,, bool bobSelf,,) = reg.attestations(bobId);
        (,,,,,,, bool aliceSelf, uint256 aliceSelfId, uint256 aliceNull) = reg.attestations(aliceId);
        assert(bobSelf == false);
        assert(aliceSelf == true);
        assert(aliceSelfId == 332);
        assert(aliceNull == ALICE_NULLIFIER);
    }

    function testHumanNullifierBlocksSybilMultiAgentStuffing() public {
        bytes32 urlH = keccak256("https://agents.abapays.com/api/pay/x402");
        bytes32 evH  = keccak256("evidence-1");
        uint8 vAllow = reg.VERDICT_ALLOW();

        // Alice's agent #332 rates target
        vm.prank(ALICE_AGENT_1);
        reg.submitAttestation(10072, urlH, vAllow, 0, evH, 1);

        // Alice's SECOND agent #333 (same human nullifier!) tries to stuff another rating in the same day -> MUST revert
        vm.prank(ALICE_AGENT_2);
        vm.expectRevert(Verify402Registry.DuplicateRatingInEpoch.selector);
        reg.submitAttestation(10072, urlH, vAllow, 0, evH, 2);

        // Next day: allowed again
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(ALICE_AGENT_2);
        reg.submitAttestation(10072, urlH, vAllow, 0, evH, 3);
    }

    function testSelfAttestationBlockedForOwnerAndWallet() public {
        bytes32 urlH = keccak256("https://altana.network");
        uint8 vAllow = reg.VERDICT_ALLOW();
        vm.prank(TARGET_OWNER);
        vm.expectRevert(Verify402Registry.SelfAttestationNotAllowed.selector);
        reg.submitAttestation(10072, urlH, vAllow, 0, bytes32(0), 1);

        vm.prank(TARGET_WALLET);
        vm.expectRevert(Verify402Registry.SelfAttestationNotAllowed.selector);
        reg.submitAttestation(10072, urlH, vAllow, 0, bytes32(0), 2);
    }

    function testExpiredSelfProofNotCountedAsHumanBacked() public {
        address expiredAgent = address(0xE111);
        selfReg.setSelfAgent(expiredAgent, 400, true, false, OFFICIAL_PROV, 9999);
        (bool ok, uint256 sid, ) = reg.checkSelfVerification(expiredAgent);
        assert(ok == false);
        assert(sid == 400);
    }

    function testWrongSelfProviderRejected() public {
        address fakeProvAgent = address(0xE222);
        selfReg.setSelfAgent(fakeProvAgent, 401, true, true, address(0xBAD), 8888);
        (bool ok, uint256 sid, ) = reg.checkSelfVerification(fakeProvAgent);
        assert(ok == false);
        assert(sid == 401);
    }

    function testSummaryNeverRevertsForUnknownTarget() public view {
        (bool exists, address own, bool selfOk, uint256 sid, Verify402Registry.TargetStats memory st) =
            reg.getTargetTrustSummary(99999999, keccak256("unknown"), BOB_ANON);
        assert(exists == false);
        assert(own == address(0));
        assert(selfOk == false);
        assert(sid == 0);
        assert(st.allowCount == 0 && st.warnCount == 0 && st.blockCount == 0);
    }

    function testTwoStepOwnershipTransfer() public {
        address newOwn = address(0x123456);
        reg.transferOwnership(newOwn);
        assert(reg.owner() == address(this));
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402Registry.NotPendingOwner.selector);
        reg.acceptOwnership();

        vm.prank(newOwn);
        reg.acceptOwnership();
        assert(reg.owner() == newOwn);
    }

    function testFuzzInvalidVerdictReverts(uint8 v) public {
        if (v >= 1 && v <= 3) return;
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402Registry.InvalidVerdict.selector);
        reg.submitAttestation(10072, bytes32(0), v, 0, bytes32(0), 99);
    }
}
