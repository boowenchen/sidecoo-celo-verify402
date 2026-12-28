// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title Verify402BaseEpochRegistry
/// @notice Minimal, non-custodial, immutable Merkle audit epoch registry for Base Mainnet (Chain ID 8453)
///         and multi-chain x402 ecosystem audits. Zero payable functions, zero proxy upgradeability.
/// @dev Compatible with Verify402EscrowGuard (IVerify402EpochRegistry) and domain-separated sorted-pair proofs:
///      leaf = keccak256(0x00 || leafDigest); node = keccak256(0x01 || min(a,b) || max(a,b))
contract Verify402BaseEpochRegistry {
    struct AuditEpoch {
        bytes32 merkleRoot;
        uint32 endpointsAudited;
        uint32 issuesFound;
        uint64 publishedAt;
        address publisher;
        string reportURI;
    }

    address public owner;
    address public pendingOwner;
    mapping(address => bool) public approvedPublishers;

    mapping(uint32 => AuditEpoch) public auditEpochs;
    uint32 public latestEpochId;
    uint256 public totalEpochsPublished;

    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event PublisherUpdated(address indexed publisher, bool approved);
    event AuditEpochPublished(
        uint32 indexed epochId,
        bytes32 indexed merkleRoot,
        uint32 endpointsAudited,
        uint32 issuesFound,
        address indexed publisher,
        string reportURI
    );

    error NotOwner();
    error NotPendingOwner();
    error NotPublisher();
    error ZeroAddress();
    error InvalidEpoch();
    error EpochAlreadyPublished();
    error EmptyRoot();

    constructor() {
        owner = msg.sender;
        approvedPublishers[msg.sender] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit PublisherUpdated(msg.sender, true);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyPublisher() {
        if (!approvedPublishers[msg.sender] && msg.sender != owner) revert NotPublisher();
        _;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        address prev = owner;
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(prev, msg.sender);
    }

    function setPublisher(address publisher, bool approved) external onlyOwner {
        if (publisher == address(0)) revert ZeroAddress();
        approvedPublishers[publisher] = approved;
        emit PublisherUpdated(publisher, approved);
    }

    function publishAuditEpoch(
        uint32 epochId,
        bytes32 merkleRoot,
        uint32 endpointsAudited,
        uint32 issuesFound,
        string calldata reportURI
    ) external onlyPublisher {
        if (epochId == 0) revert InvalidEpoch();
        if (merkleRoot == bytes32(0)) revert EmptyRoot();
        if (auditEpochs[epochId].publishedAt != 0) revert EpochAlreadyPublished();

        auditEpochs[epochId] = AuditEpoch({
            merkleRoot: merkleRoot,
            endpointsAudited: endpointsAudited,
            issuesFound: issuesFound,
            publishedAt: uint64(block.timestamp),
            publisher: msg.sender,
            reportURI: reportURI
        });

        if (epochId > latestEpochId) {
            latestEpochId = epochId;
        }
        unchecked {
            totalEpochsPublished += 1;
        }

        emit AuditEpochPublished(epochId, merkleRoot, endpointsAudited, issuesFound, msg.sender, reportURI);
    }

    function verifyFinding(
        uint32 epochId,
        bytes32 leafDigest,
        bytes32[] calldata proof
    ) external view returns (bool) {
        bytes32 root = auditEpochs[epochId].merkleRoot;
        if (root == bytes32(0)) return false;

        bytes32 computed = keccak256(abi.encodePacked(uint8(0x00), leafDigest));
        uint256 len = proof.length;
        for (uint256 i = 0; i < len; ) {
            bytes32 sibling = proof[i];
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(uint8(0x01), computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(uint8(0x01), sibling, computed));
            }
            unchecked {
                ++i;
            }
        }
        return computed == root;
    }
}
