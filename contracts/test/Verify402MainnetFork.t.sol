// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Verify402Registry} from "../src/Verify402Registry.sol";
import {Verify402AttestationRegistry} from "../src/Verify402AttestationRegistry.sol";

interface VmFork {
    function prank(address) external;
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
}

/// @notice Fork test against LIVE Celo Mainnet ERC-8004 & SelfAgentRegistry contracts (including real Self Agent #332).
contract Verify402MainnetForkTest {
    VmFork constant vm = VmFork(address(uint160(uint256(keccak256("hevm cheat code")))));

    address constant CELO_ERC8004_ID = 0x8004A169FB4a3325136EB29fA0ceB6D2e539a432;
    address constant CELO_SELF_REG   = 0xaC3DF9ABf80d0F5c020C06B04Cced27763355944;
    address constant SELF_AGENT_332  = 0xF4cbE6E06dd639628F9fc37bC135f02acF9D1273;

    function testForkLiveCeloSelfAgent332AndERC8004() public {
        vm.createSelectFork("https://forno.celo.org");
        Verify402Registry reg = new Verify402Registry(CELO_ERC8004_ID, CELO_SELF_REG);

        // 1. Live on-chain verification of our newly minted Self Agent ID #332
        (bool verified, uint256 sid, uint256 nullifier) = reg.checkSelfVerification(SELF_AGENT_332);
        assert(verified == true);
        assert(sid == 332);
        assert(nullifier != 0);

        // 2. Live cross-registry lookup on AbaPay (#9687) & Self #332
        bytes32 abapayUrl = keccak256("https://agents.abapays.com/api/pay/x402");
        (bool exists, address own, bool selfOk, uint256 selfId, ) =
            reg.getTargetTrustSummary(9687, abapayUrl, SELF_AGENT_332);
        assert(exists == true);
        assert(own != address(0));
        assert(selfOk == true);
        assert(selfId == 332);

        // 3. Submit a real Self-verified attestation on the live fork
        uint8 vWarn = reg.VERDICT_WARN();
        uint16 fNoSchema = reg.FLAG_MISSING_OUTPUT_SCHEMA();
        vm.prank(SELF_AGENT_332);
        bytes32 attId = reg.submitAttestation(9687, abapayUrl, vWarn, fNoSchema, keccak256("live-fork-evidence"), 1);
        (,,,,,,, bool isSelf, uint256 attSelfId, uint256 attNull) = reg.attestations(attId);
        assert(isSelf == true);
        assert(attSelfId == 332);
        assert(attNull == nullifier);
    }

    function testForkLiveCeloV11AttestationRegistry() public {
        vm.createSelectFork("https://forno.celo.org");
        Verify402AttestationRegistry v11 = new Verify402AttestationRegistry(CELO_ERC8004_ID, CELO_SELF_REG);
        (bool v11Self, uint256 v11Sid, uint256 v11Null) = v11.checkSelfVerification(SELF_AGENT_332);
        assert(v11Self == true);
        assert(v11Sid == 332);
        assert(v11Null != 0);

        bytes32 abapayUrl = keccak256("https://agents.abapays.com/api/pay/x402");
        uint8 vWarn = v11.VERDICT_WARN();
        uint16 fNoSchema = v11.FLAG_MISSING_OUTPUT_SCHEMA();
        vm.prank(SELF_AGENT_332);
        bytes32 v11AttId = v11.submitAttestation(9687, abapayUrl, vWarn, fNoSchema, keccak256("v11-fork"), 1);
        (,,,,,,, bool v11IsSelf, uint256 v11StoredSid, uint256 v11StoredNull) = v11.attestations(v11AttId);
        assert(v11IsSelf == true);
        assert(v11StoredSid == 332);
        assert(v11StoredNull == v11Null);
    }
}
