// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Verify402Registry} from "../src/Verify402Registry.sol";
import {Verify402AttestationRegistry} from "../src/Verify402AttestationRegistry.sol";
import {ISelfAgentRegistry} from "../src/interfaces/ISelfAgentRegistry.sol";
import {IERC8004Identity} from "../src/interfaces/IERC8004Identity.sol";

interface VmV11 {
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes4) external;
}

contract ConfigurableERC8004Mock is IERC8004Identity {
    mapping(uint256 => address) public owners;
    mapping(uint256 => address) public wallets;
    mapping(uint256 => bool) public revertWalletLookup;

    function setAgent(uint256 id, address o, address w) external {
        owners[id] = o;
        wallets[id] = w;
    }

    function setRevertWalletLookup(uint256 id, bool shouldRevert) external {
        revertWalletLookup[id] = shouldRevert;
    }

    function ownerOf(uint256 tokenId) external view returns (address) {
        address o = owners[tokenId];
        require(o != address(0), "nonexistent");
        return o;
    }

    function getAgentWallet(uint256 agentId) external view returns (address) {
        if (revertWalletLookup[agentId]) revert("wallet-lookup-reverted");
        return wallets[agentId];
    }

    function tokenURI(uint256) external pure returns (string memory) {
        return "";
    }
}

contract ConfigurableSelfMock is ISelfAgentRegistry {
    address public providerOverride;
    bool public revertSelfProvider;
    bool public revertGetProvider;
    bool public revertNullifier;

    mapping(bytes32 => bool) public verified;
    mapping(bytes32 => uint256) public ids;
    mapping(uint256 => bool) public fresh;
    mapping(uint256 => address) public providers;
    mapping(uint256 => uint256) public nullifiers;

    constructor(address provider_) {
        providerOverride = provider_;
    }

    function setSelfAgent(address addr, uint256 id, bool isVer, bool isFr, address prov, uint256 nullifier) external {
        bytes32 k = bytes32(uint256(uint160(addr)));
        verified[k] = isVer;
        ids[k] = id;
        fresh[id] = isFr;
        providers[id] = prov;
        nullifiers[id] = nullifier;
    }

    function setFaults(bool revSelfProv, bool revGetProv, bool revNull) external {
        revertSelfProvider = revSelfProv;
        revertGetProvider = revGetProv;
        revertNullifier = revNull;
    }

    function setProviderOverride(address p) external {
        providerOverride = p;
    }

    function isVerifiedAgent(bytes32 agentKey) external view returns (bool) { return verified[agentKey]; }
    function getAgentId(bytes32 agentKey) external view returns (uint256) { return ids[agentKey]; }
    function isProofFresh(uint256 agentId) external view returns (bool) { return fresh[agentId]; }
    function proofExpiresAt(uint256) external pure returns (uint256) { return type(uint256).max; }

    function selfProofProvider() external view returns (address) {
        if (revertSelfProvider) revert("provider-reverted");
        return providerOverride;
    }

    function getProofProvider(uint256 agentId) external view returns (address) {
        if (revertGetProvider) revert("get-provider-reverted");
        return providers[agentId];
    }

    function getHumanNullifier(uint256 agentId) external view returns (uint256) {
        if (revertNullifier) revert("nullifier-reverted");
        return nullifiers[agentId];
    }

    function getAgentCountForHuman(uint256) external pure returns (uint256) { return 1; }
    function sameHuman(uint256 a, uint256 b) external view returns (bool) {
        return nullifiers[a] != 0 && nullifiers[a] == nullifiers[b];
    }
}

/// @notice Reproduces both Zealynx edge cases + 3 fail-open bugs against legacy v1,
///         and proves every single one is closed in Verify402AttestationRegistry (v1.1).
contract Verify402AttestationRegistryTest {
    VmV11 constant vm = VmV11(address(uint160(uint256(keccak256("hevm cheat code")))));

    ConfigurableERC8004Mock idReg;
    ConfigurableSelfMock selfReg;
    Verify402Registry legacyV1;
    Verify402AttestationRegistry v11;

    address constant OFFICIAL_PROV = address(0x4b036aFD959B457A208F676cf44Ea3ef73Ea3E3d);
    address constant ALICE_AGENT_1 = address(0xA11CE1);
    address constant ALICE_AGENT_2 = address(0xA11CE2);
    address constant BOB_ANON      = address(0xB0B);
    address constant TARGET_OWNER  = address(0xDEAD1);
    address constant TARGET_WALLET = address(0xDEAD2);
    uint256 constant ALICE_NULLIFIER = 777777;
    uint256 constant TARGET_AGENT_ID = 10072;

    function setUp() public {
        vm.warp(1_766_534_400);
        idReg = new ConfigurableERC8004Mock();
        selfReg = new ConfigurableSelfMock(OFFICIAL_PROV);
        legacyV1 = new Verify402Registry(address(idReg), address(selfReg));
        v11 = new Verify402AttestationRegistry(address(idReg), address(selfReg));

        idReg.setAgent(TARGET_AGENT_ID, TARGET_OWNER, TARGET_WALLET);
        selfReg.setSelfAgent(ALICE_AGENT_1, 332, true, true, OFFICIAL_PROV, ALICE_NULLIFIER);
        selfReg.setSelfAgent(ALICE_AGENT_2, 333, true, true, OFFICIAL_PROV, ALICE_NULLIFIER);
    }

    // =========================================================================
    // PART 1: Reproducing the 2 @Zealynx findings + 3 fail-open bugs on v1
    // =========================================================================

    function testV1Repro_VaryingUrlHashBypassesRateLimit() public {
        uint8 vAllow = legacyV1.VERDICT_ALLOW();

        // Same human (and even same wallet) can rate the same targetAgentId repeatedly in 1 day
        // simply by varying unchecked targetUrlHash.
        vm.prank(ALICE_AGENT_1);
        legacyV1.submitAttestation(TARGET_AGENT_ID, keccak256("https://a.example/1"), vAllow, 0, bytes32(0), 1);

        vm.prank(ALICE_AGENT_1);
        legacyV1.submitAttestation(TARGET_AGENT_ID, keccak256("https://a.example/2"), vAllow, 0, bytes32(0), 2);

        vm.prank(ALICE_AGENT_2);
        legacyV1.submitAttestation(TARGET_AGENT_ID, keccak256("https://a.example/3"), vAllow, 0, bytes32(0), 3);

        // Worse: Worker querying with targetUrlHash = bytes32(0) sees zero stats!
        (, , , , Verify402Registry.TargetStats memory zeroHashStats) =
            legacyV1.getTargetTrustSummary(TARGET_AGENT_ID, bytes32(0), address(0));
        assert(legacyV1.totalAttestations() == 3);
        assert(zeroHashStats.allowCount == 0);
    }

    function testV1Repro_ZeroAgentIdBypassesSelfAttestation() public {
        uint8 vAllow = legacyV1.VERDICT_ALLOW();
        // Target owner bypasses ERC-8004 self-attestation check by passing targetAgentId = 0.
        vm.prank(TARGET_OWNER);
        bytes32 attId = legacyV1.submitAttestation(0, keccak256("https://altana.network"), vAllow, 0, bytes32(0), 1);
        (address auditor, uint256 aid,,,,,,,,) = legacyV1.attestations(attId);
        assert(auditor == TARGET_OWNER);
        assert(aid == 0);
    }

    function testV1Repro_ZeroNullifierStillCountsAsSelfVerified() public {
        address brokenNullAgent = address(0xBAD1);
        selfReg.setSelfAgent(brokenNullAgent, 501, true, true, OFFICIAL_PROV, 0);

        (bool verified, , uint256 nullifier) = legacyV1.checkSelfVerification(brokenNullAgent);
        assert(verified == true); // Bug: fails open with nullifier == 0
        assert(nullifier == 0);
    }

    function testV1Repro_ProviderLookupRevertStillCountsAsSelfVerified() public {
        selfReg.setFaults(false, true, false);
        (bool verified, , ) = legacyV1.checkSelfVerification(ALICE_AGENT_1);
        assert(verified == true); // Bug: fails open when getProofProvider reverts
    }

    function testV1Repro_NonExistentAgentCanBeRated() public {
        uint8 vBlock = legacyV1.VERDICT_BLOCK();
        vm.prank(BOB_ANON);
        bytes32 attId = legacyV1.submitAttestation(999999, bytes32(0), vBlock, 0, bytes32(0), 1);
        (, uint256 aid,,,,,,,,) = legacyV1.attestations(attId);
        assert(aid == 999999); // Bug: unknown agent accepted
    }

    // =========================================================================
    // PART 2: Proving all 5 bugs are fixed in Verify402AttestationRegistry v1.1
    // =========================================================================

    function testV11Fix_VaryingUrlHashBlockedForSameAddressAndSameHuman() public {
        uint8 vAllow = v11.VERDICT_ALLOW();
        bytes32 url1 = keccak256("https://altana.network/a");
        bytes32 url2 = keccak256("https://altana.network/b");
        bytes32 url3 = keccak256("https://altana.network/c");

        vm.prank(ALICE_AGENT_1);
        v11.submitAttestation(TARGET_AGENT_ID, url1, vAllow, 0, keccak256("ev1"), 1);

        // Same wallet with different targetUrlHash -> MUST revert
        vm.prank(ALICE_AGENT_1);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, url2, vAllow, 0, keccak256("ev2"), 2);

        // Second agent under SAME humanNullifier with different targetUrlHash -> MUST revert
        vm.prank(ALICE_AGENT_2);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, url3, vAllow, 0, keccak256("ev3"), 3);

        // Stats are aggregated cleanly under targetAgentId regardless of targetUrlHash
        (bool exists, address own, , , Verify402AttestationRegistry.TargetStats memory st) =
            v11.getTargetTrustSummary(TARGET_AGENT_ID, address(0));
        assert(exists == true);
        assert(own == TARGET_OWNER);
        assert(st.allowCount == 1);
        assert(st.selfAllowCount == 1);

        // Next day: allowed again, and stats accumulate under the same targetAgentId
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(ALICE_AGENT_2);
        v11.submitAttestation(TARGET_AGENT_ID, url3, vAllow, 0, keccak256("ev4"), 4);

        (, , , , Verify402AttestationRegistry.TargetStats memory st2) =
            v11.getTargetTrustSummary(TARGET_AGENT_ID, address(0));
        assert(st2.allowCount == 2);
        assert(st2.selfAllowCount == 2);
    }

    function testV11Fix_PerAddressLimitIsolatedAndResetsAcrossEpochBoundary() public {
        // Non-Self wallet (BOB_ANON) exercises ONLY the per-address limit path in submitAttestation.
        uint8 vAllow = v11.VERDICT_ALLOW();
        uint32 epoch0 = uint32(block.timestamp / 1 days);
        uint256 nextEpochStart = (uint256(epoch0) + 1) * 1 days;

        vm.prank(BOB_ANON);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/1"), vAllow, 0, keccak256("ev1"), 1);
        assert(v11.hasAddressRatedAgentInEpoch(epoch0, TARGET_AGENT_ID, BOB_ANON) == true);

        // Varying targetUrlHash in the same epoch hits the per-address limit.
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/2"), vAllow, 0, keccak256("ev2"), 2);

        // One second before the UTC epoch boundary: still blocked.
        vm.warp(nextEpochStart - 1);
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/3"), vAllow, 0, keccak256("ev3"), 3);

        // Exact UTC epoch boundary (epoch0 + 1): allowed once, then re-armed for epoch0 + 1.
        vm.warp(nextEpochStart);
        uint32 epoch1 = uint32(block.timestamp / 1 days);
        assert(epoch1 == epoch0 + 1);

        vm.prank(BOB_ANON);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/3"), vAllow, 0, keccak256("ev3"), 3);
        assert(v11.hasAddressRatedAgentInEpoch(epoch1, TARGET_AGENT_ID, BOB_ANON) == true);

        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/4"), vAllow, 0, keccak256("ev4"), 4);
    }

    function testV11Fix_NullifierLimitIsolatedAndResetsAcrossEpochBoundary() public {
        // Two distinct addresses under ALICE_NULLIFIER isolate the nullifier limit path
        // (second address passes hasAddressRatedAgentInEpoch and reverts on hasHumanRatedAgentInEpoch).
        uint8 vAllow = v11.VERDICT_ALLOW();
        uint32 epoch0 = uint32(block.timestamp / 1 days);
        uint256 nextEpochStart = (uint256(epoch0) + 1) * 1 days;

        vm.prank(ALICE_AGENT_1);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/a"), vAllow, 0, keccak256("ev1"), 1);
        assert(v11.hasAddressRatedAgentInEpoch(epoch0, TARGET_AGENT_ID, ALICE_AGENT_1) == true);
        assert(v11.hasAddressRatedAgentInEpoch(epoch0, TARGET_AGENT_ID, ALICE_AGENT_2) == false);
        assert(v11.hasHumanRatedAgentInEpoch(epoch0, TARGET_AGENT_ID, ALICE_NULLIFIER) == true);

        // ALICE_AGENT_2 has not rated in epoch0, so only the nullifier check blocks it.
        vm.prank(ALICE_AGENT_2);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/b"), vAllow, 0, keccak256("ev2"), 2);
        assert(v11.hasAddressRatedAgentInEpoch(epoch0, TARGET_AGENT_ID, ALICE_AGENT_2) == false);

        // One second before the UTC epoch boundary: nullifier limit still holds.
        vm.warp(nextEpochStart - 1);
        vm.prank(ALICE_AGENT_2);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/c"), vAllow, 0, keccak256("ev3"), 3);

        // Exact UTC epoch boundary (epoch0 + 1): ALICE_AGENT_2 succeeds, then ALICE_AGENT_1
        // (fresh address in epoch1) is blocked by the nullifier limit in epoch1.
        vm.warp(nextEpochStart);
        uint32 epoch1 = uint32(block.timestamp / 1 days);
        assert(epoch1 == epoch0 + 1);

        vm.prank(ALICE_AGENT_2);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/c"), vAllow, 0, keccak256("ev3"), 3);
        assert(v11.hasHumanRatedAgentInEpoch(epoch1, TARGET_AGENT_ID, ALICE_NULLIFIER) == true);
        assert(v11.hasAddressRatedAgentInEpoch(epoch1, TARGET_AGENT_ID, ALICE_AGENT_1) == false);

        vm.prank(ALICE_AGENT_1);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://agent.example/d"), vAllow, 0, keccak256("ev4"), 4);
    }

    function testV11Fix_PerTargetIsolationAcrossBothLimitsAndEpochBoundary() public {
        uint256 secondTargetId = 10073;
        idReg.setAgent(secondTargetId, address(0xDEAD3), address(0xDEAD4));

        uint8 vAllow = v11.VERDICT_ALLOW();
        uint32 epoch0 = uint32(block.timestamp / 1 days);
        uint256 nextEpochStart = (uint256(epoch0) + 1) * 1 days;

        // Rating TARGET_AGENT_ID does not block rating a distinct registered agent in the same epoch.
        vm.prank(BOB_ANON);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://t1.example"), vAllow, 0, keccak256("ev1"), 1);
        vm.prank(BOB_ANON);
        v11.submitAttestation(secondTargetId, keccak256("https://t2.example"), vAllow, 0, keccak256("ev2"), 2);

        vm.prank(ALICE_AGENT_1);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://t1.example"), vAllow, 0, keccak256("ev3"), 3);
        vm.prank(ALICE_AGENT_2);
        v11.submitAttestation(secondTargetId, keccak256("https://t2.example"), vAllow, 0, keccak256("ev4"), 4);

        // Both targets remain independently blocked in epoch0 even if URL hashes are swapped.
        vm.prank(ALICE_AGENT_2);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://t2.example"), vAllow, 0, keccak256("ev5"), 5);

        vm.prank(ALICE_AGENT_1);
        vm.expectRevert(Verify402AttestationRegistry.DuplicateRatingInEpoch.selector);
        v11.submitAttestation(secondTargetId, keccak256("https://t1.example"), vAllow, 0, keccak256("ev6"), 6);

        // Crossing into epoch0 + 1 re-opens both targets while targetAgentId == 0 remains rejected.
        vm.warp(nextEpochStart);
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.EmptyTarget.selector);
        v11.submitAttestation(0, keccak256("https://t1.example"), vAllow, 0, keccak256("ev7"), 7);

        vm.prank(ALICE_AGENT_2);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://t1.example/next"), vAllow, 0, keccak256("ev8"), 8);
    }

    function testV11Fix_ZeroAgentIdRejected() public {
        uint8 vAllow = v11.VERDICT_ALLOW();
        vm.prank(TARGET_OWNER);
        vm.expectRevert(Verify402AttestationRegistry.EmptyTarget.selector);
        v11.submitAttestation(0, keccak256("https://altana.network"), vAllow, 0, bytes32(0), 1);

        vm.prank(ALICE_AGENT_1);
        vm.expectRevert(Verify402AttestationRegistry.EmptyTarget.selector);
        v11.submitAttestation(0, keccak256("https://x402-doctor.fizzl.eu"), vAllow, 0, bytes32(0), 2);
    }

    function testV11Fix_UnknownAgentRejected() public {
        uint8 vBlock = v11.VERDICT_BLOCK();
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.UnknownAgent.selector);
        v11.submitAttestation(999999, bytes32(0), vBlock, 0, bytes32(0), 1);
    }

    function testV11Fix_SelfAttestationBlockedForOwnerAndWallet() public {
        uint8 vAllow = v11.VERDICT_ALLOW();
        vm.prank(TARGET_OWNER);
        vm.expectRevert(Verify402AttestationRegistry.SelfAttestationNotAllowed.selector);
        v11.submitAttestation(TARGET_AGENT_ID, bytes32(0), vAllow, 0, bytes32(0), 1);

        vm.prank(TARGET_WALLET);
        vm.expectRevert(Verify402AttestationRegistry.SelfAttestationNotAllowed.selector);
        v11.submitAttestation(TARGET_AGENT_ID, keccak256("https://any.url"), vAllow, 0, bytes32(0), 2);
    }

    function testV11Fix_RevertingAgentWalletFailsClosed() public {
        idReg.setRevertWalletLookup(TARGET_AGENT_ID, true);
        uint8 vAllow = v11.VERDICT_ALLOW();

        vm.prank(TARGET_WALLET);
        vm.expectRevert(Verify402AttestationRegistry.AgentWalletLookupFailed.selector);
        v11.submitAttestation(TARGET_AGENT_ID, bytes32(0), vAllow, 0, bytes32(0), 1);
    }

    function testV11Fix_ZeroOrRevertingNullifierNotCountedAsSelfVerified() public {
        // Case A: zero nullifier
        address zeroNullAgent = address(0xBAD1);
        selfReg.setSelfAgent(zeroNullAgent, 501, true, true, OFFICIAL_PROV, 0);

        (bool vA, uint256 sidA, uint256 nA) = v11.checkSelfVerification(zeroNullAgent);
        assert(vA == false);
        assert(sidA == 501);
        assert(nA == 0);

        uint8 vAllow = v11.VERDICT_ALLOW();
        vm.prank(zeroNullAgent);
        bytes32 attId = v11.submitAttestation(TARGET_AGENT_ID, bytes32(0), vAllow, 0, bytes32(0), 1);
        (,,,,,,, bool isSelf,, uint256 storedNull) = v11.attestations(attId);
        assert(isSelf == false);
        assert(storedNull == 0);

        (, , , , Verify402AttestationRegistry.TargetStats memory st) =
            v11.getTargetTrustSummary(TARGET_AGENT_ID, zeroNullAgent);
        assert(st.allowCount == 1);
        assert(st.selfAllowCount == 0);

        // Case B: reverting getHumanNullifier
        selfReg.setFaults(false, false, true);
        (bool vB, uint256 sidB, uint256 nB) = v11.checkSelfVerification(ALICE_AGENT_1);
        assert(vB == false);
        assert(sidB == 332);
        assert(nB == 0);
    }

    function testV11Fix_RevertingOrZeroProviderNotCountedAsSelfVerified() public {
        // Case A: getProofProvider reverts
        selfReg.setFaults(false, true, false);
        (bool vA, , ) = v11.checkSelfVerification(ALICE_AGENT_1);
        assert(vA == false);

        // Case B: selfProofProvider reverts
        selfReg.setFaults(true, false, false);
        (bool vB, , ) = v11.checkSelfVerification(ALICE_AGENT_1);
        assert(vB == false);

        // Case C: selfProofProvider returns address(0)
        selfReg.setFaults(false, false, false);
        selfReg.setProviderOverride(address(0));
        (bool vC, , ) = v11.checkSelfVerification(ALICE_AGENT_1);
        assert(vC == false);

        // Case D: mismatched provider
        selfReg.setProviderOverride(OFFICIAL_PROV);
        address fakeProv = address(0xBAD2);
        selfReg.setSelfAgent(fakeProv, 502, true, true, address(0x1111), 88888);
        (bool vD, , ) = v11.checkSelfVerification(fakeProv);
        assert(vD == false);
    }

    function testV11AntiFrontrunSenderBoundId() public {
        bytes32 urlH = keccak256("https://altana.network");
        bytes32 evH = keccak256("ev");
        uint8 vAllow = v11.VERDICT_ALLOW();
        uint8 vWarn = v11.VERDICT_WARN();

        vm.prank(BOB_ANON);
        bytes32 bobId = v11.submitAttestation(TARGET_AGENT_ID, urlH, vWarn, 0, evH, 1);

        vm.prank(ALICE_AGENT_1);
        bytes32 aliceId = v11.submitAttestation(TARGET_AGENT_ID, urlH, vAllow, 0, evH, 1);

        assert(bobId != aliceId);
        (,,,,,,, bool bobSelf,,) = v11.attestations(bobId);
        (,,,,,,, bool aliceSelf, uint256 aliceSid, uint256 aliceNull) = v11.attestations(aliceId);
        assert(bobSelf == false);
        assert(aliceSelf == true);
        assert(aliceSid == 332);
        assert(aliceNull == ALICE_NULLIFIER);
    }

    function testV11SummaryNeverRevertsForUnknownAgent() public view {
        (bool exists, address own, bool selfOk, uint256 sid, Verify402AttestationRegistry.TargetStats memory st) =
            v11.getTargetTrustSummary(99999999, BOB_ANON);
        assert(exists == false);
        assert(own == address(0));
        assert(selfOk == false);
        assert(sid == 0);
        assert(st.allowCount == 0 && st.warnCount == 0 && st.blockCount == 0);
    }

    function testV11FuzzInvalidVerdictReverts(uint8 v) public {
        if (v >= 1 && v <= 3) return;
        vm.prank(BOB_ANON);
        vm.expectRevert(Verify402AttestationRegistry.InvalidVerdict.selector);
        v11.submitAttestation(TARGET_AGENT_ID, bytes32(0), v, 0, bytes32(0), 77);
    }
}
