// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Minimal interface to Verify402Registry (0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44)
///         for verifying Merkle audit epochs on-chain.
interface IVerify402EpochRegistry {
    function auditEpochs(uint32 epochId)
        external
        view
        returns (
            bytes32 merkleRoot,
            uint32 endpointsAudited,
            uint32 issuesFound,
            uint64 publishedAt,
            address publisher,
            string memory reportURI
        );

    function verifyFinding(
        uint32 epochId,
        bytes32 leafDigest,
        bytes32[] calldata proof
    ) external view returns (bool);
}

/// @title Verify402EscrowGuard
/// @notice Reference consumer showing how a downstream escrow or settlement contract can gate
///         payouts using Verify402 Epoch 2+ ABI-encoded Merkle leaves.
/// @dev Security properties:
///      1) Recomputes leafDigest on-chain from structured fields (never accepts an opaque leaf hash).
///      2) Binds chainId, epochId, kind, targetHash, and verdict so a seller cannot reuse another
///         seller's valid proof or replay a proof from a different chain/epoch.
///      3) Enforces epoch freshness (maxEpochAge) against Verify402Registry.auditEpochs(epochId).publishedAt.
///      4) Deliberately ignores subjective community attestation counts so no single human can
///         grief or permanently freeze an arbitrary seller.
contract Verify402EscrowGuard {
    /// @notice Domain tag matching scanner/build_epoch.py (Epoch 2+ ABI-encoded leaf schema).
    bytes32 public constant LEAF_SCHEMA_V2 = keccak256("verify402.finding.v2");

    uint8 public constant KIND_X402_ENDPOINT = 1;
    uint8 public constant KIND_ERC8004_AGENT = 2;

    uint8 public constant VERDICT_ALLOW = 1;
    uint8 public constant VERDICT_WARN  = 2;
    uint8 public constant VERDICT_BLOCK = 3;

    struct FindingLeaf {
        uint8 kind;
        uint256 chainId;
        uint32 epochId;
        bytes32 targetHash;
        uint8 verdict;
        uint16 riskFlags;
        bytes32 evidenceHash;
    }

    struct EscrowOrder {
        address buyer;
        address seller;
        uint8 expectedKind;
        bytes32 expectedTargetHash;
        uint8 maxAllowedVerdict; // VERDICT_ALLOW (1) or VERDICT_WARN (2); VERDICT_BLOCK (3) is never allowed.
        uint64 maxEpochAge;
        uint64 expiresAt;
        uint256 amount;
        bool settled;
    }

    IVerify402EpochRegistry public immutable epochRegistry;
    uint256 public nextOrderId = 1;
    mapping(uint256 => EscrowOrder) public orders;

    event EscrowCreated(
        uint256 indexed orderId,
        address indexed buyer,
        address indexed seller,
        uint8 expectedKind,
        bytes32 expectedTargetHash,
        uint256 amount
    );
    event EscrowReleased(
        uint256 indexed orderId,
        uint32 indexed epochId,
        bytes32 leafDigest,
        uint8 verdict,
        address indexed seller,
        uint256 amount
    );
    event EscrowRefunded(uint256 indexed orderId, address indexed buyer, uint256 amount);

    error ZeroAddress();
    error ZeroAmount();
    error InvalidKind();
    error InvalidTarget();
    error InvalidMaxVerdict();
    error InvalidExpiry();
    error OrderNotFound();
    error OrderAlreadySettled();
    error OrderExpired();
    error OrderNotExpired();
    error WrongChainId();
    error EpochNotPublished();
    error EpochExpired();
    error KindMismatch();
    error TargetMismatch();
    error VerdictNotAllowed();
    error InvalidMerkleProof();
    error TransferFailed();

    constructor(address epochRegistry_) {
        if (epochRegistry_ == address(0)) revert ZeroAddress();
        epochRegistry = IVerify402EpochRegistry(epochRegistry_);
    }

    /// @notice Computes the canonical Epoch 2+ leafDigest from structured fields.
    function computeLeafDigest(FindingLeaf calldata leaf) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                LEAF_SCHEMA_V2,
                leaf.kind,
                leaf.chainId,
                leaf.epochId,
                leaf.targetHash,
                leaf.verdict,
                leaf.riskFlags,
                leaf.evidenceHash
            )
        );
    }

    /// @notice Canonical targetHash helper for x402 endpoint URLs.
    function computeEndpointTargetHash(string calldata endpointUrl) external pure returns (bytes32) {
        return keccak256(bytes(endpointUrl));
    }

    /// @notice Canonical targetHash helper for ERC-8004 agent IDs.
    function computeAgentTargetHash(uint256 agentId) external pure returns (bytes32) {
        return bytes32(agentId);
    }

    /// @notice Pure verification gate that any downstream contract can call before paying a seller.
    function verifyTargetVerdict(
        uint8 expectedKind,
        bytes32 expectedTargetHash,
        uint8 maxAllowedVerdict,
        uint64 maxEpochAge,
        FindingLeaf calldata leaf,
        bytes32[] calldata proof
    ) public view returns (bytes32 leafDigest) {
        if (maxAllowedVerdict < VERDICT_ALLOW || maxAllowedVerdict >= VERDICT_BLOCK) {
            revert InvalidMaxVerdict();
        }
        if (leaf.chainId != block.chainid) revert WrongChainId();
        if (leaf.kind != expectedKind) revert KindMismatch();
        if (leaf.targetHash != expectedTargetHash) revert TargetMismatch();
        if (leaf.verdict < VERDICT_ALLOW || leaf.verdict > maxAllowedVerdict) {
            revert VerdictNotAllowed();
        }

        (bytes32 root, , , uint64 publishedAt, , ) = epochRegistry.auditEpochs(leaf.epochId);
        if (root == bytes32(0) || publishedAt == 0) revert EpochNotPublished();
        if (block.timestamp > uint256(publishedAt) + uint256(maxEpochAge)) {
            revert EpochExpired();
        }

        leafDigest = computeLeafDigest(leaf);
        bool ok = epochRegistry.verifyFinding(leaf.epochId, leafDigest, proof);
        if (!ok) revert InvalidMerkleProof();
    }

    /// @notice Lock native CELO for a seller; release requires a fresh Verify402 Merkle proof.
    function createEscrow(
        address seller,
        uint8 expectedKind,
        bytes32 expectedTargetHash,
        uint8 maxAllowedVerdict,
        uint64 maxEpochAge,
        uint64 expiresAt
    ) external payable returns (uint256 orderId) {
        if (seller == address(0)) revert ZeroAddress();
        if (msg.value == 0) revert ZeroAmount();
        if (expectedKind != KIND_X402_ENDPOINT && expectedKind != KIND_ERC8004_AGENT) revert InvalidKind();
        if (expectedTargetHash == bytes32(0)) revert InvalidTarget();
        if (maxAllowedVerdict < VERDICT_ALLOW || maxAllowedVerdict >= VERDICT_BLOCK) revert InvalidMaxVerdict();
        if (expiresAt <= block.timestamp) revert InvalidExpiry();

        orderId = nextOrderId++;
        orders[orderId] = EscrowOrder({
            buyer: msg.sender,
            seller: seller,
            expectedKind: expectedKind,
            expectedTargetHash: expectedTargetHash,
            maxAllowedVerdict: maxAllowedVerdict,
            maxEpochAge: maxEpochAge,
            expiresAt: expiresAt,
            amount: msg.value,
            settled: false
        });

        emit EscrowCreated(orderId, msg.sender, seller, expectedKind, expectedTargetHash, msg.value);
    }

    /// @notice Release escrow funds to the seller once a valid, fresh Verify402 finding proof is verified.
    function releaseWithProof(
        uint256 orderId,
        FindingLeaf calldata leaf,
        bytes32[] calldata proof
    ) external {
        EscrowOrder storage o = orders[orderId];
        if (o.buyer == address(0)) revert OrderNotFound();
        if (o.settled) revert OrderAlreadySettled();
        if (block.timestamp > o.expiresAt) revert OrderExpired();

        bytes32 leafDigest = verifyTargetVerdict(
            o.expectedKind,
            o.expectedTargetHash,
            o.maxAllowedVerdict,
            o.maxEpochAge,
            leaf,
            proof
        );

        o.settled = true;
        uint256 amt = o.amount;
        address seller = o.seller;

        emit EscrowReleased(orderId, leaf.epochId, leafDigest, leaf.verdict, seller, amt);

        (bool sent, ) = seller.call{value: amt}("");
        if (!sent) revert TransferFailed();
    }

    /// @notice Refund buyer if the escrow expires before a valid proof is presented.
    function refundExpired(uint256 orderId) external {
        EscrowOrder storage o = orders[orderId];
        if (o.buyer == address(0)) revert OrderNotFound();
        if (o.settled) revert OrderAlreadySettled();
        if (block.timestamp <= o.expiresAt) revert OrderNotExpired();

        o.settled = true;
        uint256 amt = o.amount;
        address buyer = o.buyer;

        emit EscrowRefunded(orderId, buyer, amt);

        (bool sent, ) = buyer.call{value: amt}("");
        if (!sent) revert TransferFailed();
    }
}
