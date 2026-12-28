// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Verify402BaseEpochRegistry} from "../src/Verify402BaseEpochRegistry.sol";

interface VmBase {
    function prank(address) external;
    function expectRevert(bytes4) external;
}

contract Verify402BaseEpochRegistryTest {
    VmBase internal constant vm = VmBase(address(uint160(uint256(keccak256("hevm cheat code")))));

    Verify402BaseEpochRegistry internal reg;
    address internal publisher = address(0x1111);
    address internal stranger = address(0x2222);

    function setUp() public {
        reg = new Verify402BaseEpochRegistry();
    }

    function _hashLeaf(bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), digest));
    }

    function _hashNode(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(uint8(0x01), a, b))
            : keccak256(abi.encodePacked(uint8(0x01), b, a));
    }

    function testPublishAndVerifyAndRejectTamper() public {
        bytes32 d1 = keccak256("base-seller-1");
        bytes32 d2 = keccak256("base-seller-2");
        bytes32 l1 = _hashLeaf(d1);
        bytes32 l2 = _hashLeaf(d2);
        bytes32 root = _hashNode(l1, l2);

        reg.setPublisher(publisher, true);
        vm.prank(publisher);
        reg.publishAuditEpoch(1, root, 2, 1, "https://raw.githubusercontent.com/boowenchen/sidecoo-celo-verify402/main/data/base-epoch-1.json");

        require(reg.latestEpochId() == 1, "latestEpochId mismatch");
        require(reg.totalEpochsPublished() == 1, "totalEpochsPublished mismatch");

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = l2;
        require(reg.verifyFinding(1, d1, proof), "valid proof failed");

        bytes32 bad = bytes32(uint256(d1) ^ 1);
        require(!reg.verifyFinding(1, bad, proof), "tampered leaf accepted");
        require(!reg.verifyFinding(99, d1, proof), "unknown epoch accepted");
    }

    function testUnauthorizedPublisherReverts() public {
        vm.prank(stranger);
        vm.expectRevert(Verify402BaseEpochRegistry.NotPublisher.selector);
        reg.publishAuditEpoch(1, keccak256("r"), 1, 0, "uri");
    }

    function testDuplicateEpochReverts() public {
        reg.publishAuditEpoch(1, keccak256("r"), 1, 0, "uri");
        vm.expectRevert(Verify402BaseEpochRegistry.EpochAlreadyPublished.selector);
        reg.publishAuditEpoch(1, keccak256("r2"), 1, 0, "uri2");
    }

    function testTwoStepOwnershipAndRevokePublisher() public {
        reg.setPublisher(publisher, true);
        reg.setPublisher(publisher, false);
        vm.prank(publisher);
        vm.expectRevert(Verify402BaseEpochRegistry.NotPublisher.selector);
        reg.publishAuditEpoch(1, keccak256("r"), 1, 0, "uri");

        reg.transferOwnership(stranger);
        require(reg.owner() == address(this), "owner changed early");
        vm.prank(stranger);
        reg.acceptOwnership();
        require(reg.owner() == stranger, "owner not updated");
    }
}
