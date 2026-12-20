// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISelfAgentRegistry} from "./interfaces/ISelfAgentRegistry.sol";
import {IERC8004Identity} from "./interfaces/IERC8004Identity.sol";

/// @title Verify402Registry
/// @notice Non-custodial, zero-upgrade verification & Merkle audit registry for Celo ERC-8004 agents and x402 endpoints.
/// @dev Enforces sender-bound anti-frontrun attestation IDs, anti-self-rating against ERC-8004 ownership,
///      and Self Agent ID human-nullifier sybil resistance so one human cannot stuff multiple ratings for the same target.
contract Verify402Registry {
    // -------------------------------------------------------------------------
    // Risk flag bitmask constants (reused identically by off-chain scanner & MCP)
    // -------------------------------------------------------------------------
    uint16 public constant FLAG_MISSING_OUTPUT_SCHEMA  = 1 << 0;
    uint16 public constant FLAG_HEADER_OVERFLOW_8KB    = 1 << 1;
    uint16 public constant FLAG_EMPTY_OR_NON_JSON_200  = 1 << 2;
    uint16 public constant FLAG_MISSING_REG_BACKREF    = 1 << 3;
    uint16 public constant FLAG_PAYTO_MISMATCH         = 1 << 4;
    uint16 public constant FLAG_LONG_REPLAY_TIMEOUT    = 1 << 5;
    uint16 public constant FLAG_UNREACHABLE_ENDPOINT   = 1 << 6;
    uint16 public constant FLAG_ZERO_SERVICES          = 1 << 7;

    uint8 public constant VERDICT_ALLOW = 1;
    uint8 public constant VERDICT_WARN  = 2;
    uint8 public constant VERDICT_BLOCK = 3;

    // -------------------------------------------------------------------------
    // Immutable external Celo registries
    // -------------------------------------------------------------------------
    IERC8004Identity public immutable erc8004Identity;
    ISelfAgentRegistry public immutable selfAgentRegistry;

    // -------------------------------------------------------------------------
    // Ownership & publisher governance (2-step transfer, non-custodial, no admin withdraw)
    // -------------------------------------------------------------------------
    address public owner;
    address public pendingOwner;
    mapping(address => bool) public approvedPublishers;

    // -------------------------------------------------------------------------
    // Audit epochs (immutable once published)
    // -------------------------------------------------------------------------
    struct AuditEpoch {
        bytes32 merkleRoot;
        uint32 endpointsAudited;
        uint32 issuesFound;
        uint64 publishedAt;
        address publisher;
        string reportURI;
    }

    mapping(uint32 => AuditEpoch) public auditEpochs;
    uint32 public latestEpochId;
    uint256 public totalEpochsPublished;

    // -------------------------------------------------------------------------
    // Anti-frontrun, sybil-resistant attestations
    // -------------------------------------------------------------------------
    struct Attestation {
        address auditor;
        uint256 targetAgentId;
        bytes32 targetUrlHash;
        uint8 verdict;
        uint16 riskFlags;
        bytes32 evidenceHash;
        uint64 timestamp;
        bool selfVerified;
        uint256 auditorSelfAgentId;
        uint256 auditorNullifier;
    }

    struct TargetStats {
        uint32 allowCount;
        uint32 warnCount;
        uint32 blockCount;
        uint32 selfAllowCount;
        uint32 selfWarnCount;
        uint32 selfBlockCount;
        uint64 lastUpdated;
    }

    mapping(bytes32 => Attestation) public attestations;
    mapping(bytes32 => TargetStats) private _targetStats;
    /// @dev Prevents a single human (even across up to 10 Self Agent IDs) from stuffing multiple ratings per target per epoch.
    mapping(uint32 => mapping(bytes32 => mapping(uint256 => bool))) public hasHumanRatedTargetInEpoch;
    /// @dev Prevents the same wallet from double-rating a target within the same epoch.
    mapping(uint32 => mapping(bytes32 => mapping(address => bool))) public hasAddressRatedTargetInEpoch;

    uint256 public totalAttestations;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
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
    event VerificationAttested(
        bytes32 indexed attestationId,
        bytes32 indexed targetKey,
        uint256 indexed targetAgentId,
        address auditor,
        uint8 verdict,
        uint16 riskFlags,
        bytes32 evidenceHash,
        bool selfVerified,
        uint256 auditorSelfAgentId
    );

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------
    error NotOwner();
    error NotPendingOwner();
    error NotPublisher();
    error ZeroAddress();
    error InvalidEpoch();
    error EpochAlreadyPublished();
    error EmptyRoot();
    error InvalidVerdict();
    error EmptyTarget();
    error AttestationAlreadyExists();
    error SelfAttestationNotAllowed();
    error DuplicateRatingInEpoch();

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------
    constructor(address erc8004Identity_, address selfAgentRegistry_) {
        if (erc8004Identity_ == address(0) || selfAgentRegistry_ == address(0)) {
            revert ZeroAddress();
        }
        erc8004Identity = IERC8004Identity(erc8004Identity_);
        selfAgentRegistry = ISelfAgentRegistry(selfAgentRegistry_);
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

    // -------------------------------------------------------------------------
    // Governance (2-step ownership transfer)
    // -------------------------------------------------------------------------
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

    // -------------------------------------------------------------------------
    // Audit Epoch Merkle Root Publication & Verification
    // -------------------------------------------------------------------------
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

    /// @notice Domain-separated sorted-pair Merkle proof verification.
    /// @dev leaf = keccak256(0x00 || leafDigest); node = keccak256(0x01 || min(a,b) || max(a,b))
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

    // -------------------------------------------------------------------------
    // Anti-frontrun, Sybil-resistant Verification Attestations
    // -------------------------------------------------------------------------
    function computeTargetKey(uint256 targetAgentId, bytes32 targetUrlHash) public pure returns (bytes32) {
        return keccak256(abi.encode(targetAgentId, targetUrlHash));
    }

    /// @notice Deterministic, sender-bound attestation ID preventing mempool hash-squatting.
    function computeAttestationId(
        address auditor,
        uint256 targetAgentId,
        bytes32 targetUrlHash,
        uint64 nonce
    ) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), auditor, targetAgentId, targetUrlHash, nonce));
    }

    /// @notice Submit a verifiable audit verdict for an ERC-8004 agent and/or x402 endpoint URL hash.
    /// @dev Checks Self Agent ID on-chain (both isVerifiedAgent AND isProofFresh AND official selfProofProvider)
    ///      and enforces one rating per human nullifier per target per epoch.
    function submitAttestation(
        uint256 targetAgentId,
        bytes32 targetUrlHash,
        uint8 verdict,
        uint16 riskFlags,
        bytes32 evidenceHash,
        uint64 nonce
    ) external returns (bytes32 attestationId) {
        if (targetAgentId == 0 && targetUrlHash == bytes32(0)) revert EmptyTarget();
        if (verdict < VERDICT_ALLOW || verdict > VERDICT_BLOCK) revert InvalidVerdict();

        // Anti-self-attestation: block ERC-8004 owner or registered agentWallet from rating themselves
        if (targetAgentId != 0) {
            (bool okOwner, address targetOwner) = _safeERC8004Owner(targetAgentId);
            if (okOwner && targetOwner == msg.sender) revert SelfAttestationNotAllowed();
            (bool okWallet, address targetWallet) = _safeERC8004Wallet(targetAgentId);
            if (okWallet && targetWallet == msg.sender) revert SelfAttestationNotAllowed();
        }

        attestationId = computeAttestationId(msg.sender, targetAgentId, targetUrlHash, nonce);
        if (attestations[attestationId].timestamp != 0) revert AttestationAlreadyExists();

        bytes32 targetKey = computeTargetKey(targetAgentId, targetUrlHash);
        uint32 epochBucket = uint32(block.timestamp / 1 days);

        if (hasAddressRatedTargetInEpoch[epochBucket][targetKey][msg.sender]) {
            revert DuplicateRatingInEpoch();
        }
        hasAddressRatedTargetInEpoch[epochBucket][targetKey][msg.sender] = true;

        (bool isSelfHuman, uint256 selfId, uint256 humanNullifier) = checkSelfVerification(msg.sender);
        if (isSelfHuman && humanNullifier != 0) {
            if (hasHumanRatedTargetInEpoch[epochBucket][targetKey][humanNullifier]) {
                revert DuplicateRatingInEpoch();
            }
            hasHumanRatedTargetInEpoch[epochBucket][targetKey][humanNullifier] = true;
        }

        attestations[attestationId] = Attestation({
            auditor: msg.sender,
            targetAgentId: targetAgentId,
            targetUrlHash: targetUrlHash,
            verdict: verdict,
            riskFlags: riskFlags,
            evidenceHash: evidenceHash,
            timestamp: uint64(block.timestamp),
            selfVerified: isSelfHuman,
            auditorSelfAgentId: selfId,
            auditorNullifier: humanNullifier
        });

        TargetStats storage st = _targetStats[targetKey];
        if (verdict == VERDICT_ALLOW) {
            st.allowCount += 1;
            if (isSelfHuman) st.selfAllowCount += 1;
        } else if (verdict == VERDICT_WARN) {
            st.warnCount += 1;
            if (isSelfHuman) st.selfWarnCount += 1;
        } else {
            st.blockCount += 1;
            if (isSelfHuman) st.selfBlockCount += 1;
        }
        st.lastUpdated = uint64(block.timestamp);

        unchecked {
            totalAttestations += 1;
        }

        emit VerificationAttested(
            attestationId,
            targetKey,
            targetAgentId,
            msg.sender,
            verdict,
            riskFlags,
            evidenceHash,
            isSelfHuman,
            selfId
        );
    }

    // -------------------------------------------------------------------------
    // Safe, non-reverting cross-registry view helpers
    // -------------------------------------------------------------------------
    /// @notice Checks full Self Agent ID validity: registered + fresh proof + official Self provider.
    function checkSelfVerification(address agentAddr)
        public
        view
        returns (bool verified, uint256 selfAgentId, uint256 humanNullifier)
    {
        bytes32 agentKey = bytes32(uint256(uint160(agentAddr)));
        try selfAgentRegistry.isVerifiedAgent(agentKey) returns (bool isReg) {
            if (!isReg) return (false, 0, 0);
            try selfAgentRegistry.getAgentId(agentKey) returns (uint256 aid) {
                if (aid == 0) return (false, 0, 0);
                try selfAgentRegistry.isProofFresh(aid) returns (bool fresh) {
                    if (!fresh) return (false, aid, 0);
                    // Require official Self Hub provider when available
                    bool providerOk = true;
                    try selfAgentRegistry.getProofProvider(aid) returns (address prov) {
                        try selfAgentRegistry.selfProofProvider() returns (address expected) {
                            if (expected != address(0)) {
                                providerOk = (prov == expected);
                            }
                        } catch {}
                    } catch {}
                    if (!providerOk) return (false, aid, 0);
                    uint256 nullifier = 0;
                    try selfAgentRegistry.getHumanNullifier(aid) returns (uint256 n) {
                        nullifier = n;
                    } catch {}
                    return (true, aid, nullifier);
                } catch {
                    return (false, aid, 0);
                }
            } catch {
                return (false, 0, 0);
            }
        } catch {
            return (false, 0, 0);
        }
    }

    /// @notice Never-reverting trust aggregate for an ERC-8004 agent / x402 URL hash.
    function getTargetTrustSummary(
        uint256 targetAgentId,
        bytes32 targetUrlHash,
        address candidateSelfAddr
    )
        external
        view
        returns (
            bool erc8004Exists,
            address erc8004Owner,
            bool selfHumanBacked,
            uint256 selfAgentId,
            TargetStats memory stats
        )
    {
        if (targetAgentId != 0) {
            (erc8004Exists, erc8004Owner) = _safeERC8004Owner(targetAgentId);
        }
        if (candidateSelfAddr != address(0)) {
            (selfHumanBacked, selfAgentId, ) = checkSelfVerification(candidateSelfAddr);
        }
        bytes32 targetKey = computeTargetKey(targetAgentId, targetUrlHash);
        stats = _targetStats[targetKey];
    }

    function _safeERC8004Owner(uint256 agentId) internal view returns (bool ok, address ownerAddr) {
        try erc8004Identity.ownerOf(agentId) returns (address a) {
            return (a != address(0), a);
        } catch {
            return (false, address(0));
        }
    }

    function _safeERC8004Wallet(uint256 agentId) internal view returns (bool ok, address walletAddr) {
        try erc8004Identity.getAgentWallet(agentId) returns (address a) {
            return (a != address(0), a);
        } catch {
            return (false, address(0));
        }
    }
}
