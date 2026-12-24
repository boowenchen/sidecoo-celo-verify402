// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISelfAgentRegistry} from "./interfaces/ISelfAgentRegistry.sol";
import {IERC8004Identity} from "./interfaces/IERC8004Identity.sol";

/// @title Verify402AttestationRegistry (v1.1)
/// @notice Non-custodial, zero-upgrade attestation registry for Celo ERC-8004 agents.
/// @dev Audit epochs remain on Verify402Registry (0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44).
///      v1.1 fixes two edge cases reported by Zealynx on the Celo Forum plus three fail-open lookup bugs:
///      1) Rate limits and target stats are keyed strictly by targetAgentId (targetUrlHash is evidence only).
///      2) targetAgentId == 0 is rejected; endpoint-only findings live exclusively in Merkle epochs.
///      3) Non-existent ERC-8004 agents revert; getAgentWallet lookup fails closed.
///      4) Self verification fails closed on zero/reverting humanNullifier or reverting/zero proof provider.
contract Verify402AttestationRegistry {
    // -------------------------------------------------------------------------
    // Risk flag bitmask constants (aligned with off-chain scanner & MCP worker)
    // -------------------------------------------------------------------------
    uint16 public constant FLAG_MISSING_OUTPUT_SCHEMA  = 1 << 0;
    uint16 public constant FLAG_HEADER_OVERFLOW_16KB   = 1 << 1; // > 16,384 B (Node.js/undici default limit)
    uint16 public constant FLAG_EMPTY_OR_NON_JSON_200  = 1 << 2;
    uint16 public constant FLAG_MISSING_REG_BACKREF    = 1 << 3;
    uint16 public constant FLAG_PAYTO_MISMATCH         = 1 << 4;
    uint16 public constant FLAG_LONG_REPLAY_TIMEOUT    = 1 << 5;
    uint16 public constant FLAG_UNREACHABLE_ENDPOINT   = 1 << 6;
    uint16 public constant FLAG_ZERO_SERVICES          = 1 << 7;
    uint16 public constant FLAG_LARGE_HEADER_8KB       = 1 << 8; // 8,193..16,384 B (WARN only, not BLOCK)

    uint8 public constant VERDICT_ALLOW = 1;
    uint8 public constant VERDICT_WARN  = 2;
    uint8 public constant VERDICT_BLOCK = 3;

    // -------------------------------------------------------------------------
    // Immutable external Celo registries
    // -------------------------------------------------------------------------
    IERC8004Identity public immutable erc8004Identity;
    ISelfAgentRegistry public immutable selfAgentRegistry;

    // -------------------------------------------------------------------------
    // Anti-frontrun, sybil-resistant agent attestations
    // -------------------------------------------------------------------------
    struct Attestation {
        address auditor;
        uint256 targetAgentId;
        bytes32 targetUrlHash; // Optional evidence hash only; never used in rate-limit or stats keys.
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
    mapping(uint256 => TargetStats) private _agentStats;

    /// @dev Daily limit per human nullifier per targetAgentId (single agent-level key).
    mapping(uint32 => mapping(uint256 => mapping(uint256 => bool))) public hasHumanRatedAgentInEpoch;
    /// @dev Daily limit per wallet address per targetAgentId (single agent-level key).
    mapping(uint32 => mapping(uint256 => mapping(address => bool))) public hasAddressRatedAgentInEpoch;

    uint256 public totalAttestations;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
    event VerificationAttested(
        bytes32 indexed attestationId,
        uint256 indexed targetAgentId,
        bytes32 targetUrlHash,
        address indexed auditor,
        uint8 verdict,
        uint16 riskFlags,
        bytes32 evidenceHash,
        bool selfVerified,
        uint256 auditorSelfAgentId
    );

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error InvalidVerdict();
    error EmptyTarget();
    error UnknownAgent();
    error AgentWalletLookupFailed();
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
    }

    // -------------------------------------------------------------------------
    // Deterministic identifiers
    // -------------------------------------------------------------------------
    /// @notice Agent-level canonical key (kept as a helper for off-chain indexers).
    function computeTargetKey(uint256 targetAgentId) public pure returns (bytes32) {
        return keccak256(abi.encode(targetAgentId, bytes32(0)));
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

    // -------------------------------------------------------------------------
    // Submit attestation (strictly ERC-8004 agent-bound)
    // -------------------------------------------------------------------------
    /// @notice Submit a verifiable audit verdict for an existing Celo ERC-8004 agent.
    /// @dev Rejects targetAgentId == 0 and non-existent agents. Rate limits and stats are keyed
    ///      strictly by targetAgentId so varying targetUrlHash cannot bypass daily limits.
    function submitAttestation(
        uint256 targetAgentId,
        bytes32 targetUrlHash,
        uint8 verdict,
        uint16 riskFlags,
        bytes32 evidenceHash,
        uint64 nonce
    ) external returns (bytes32 attestationId) {
        if (targetAgentId == 0) revert EmptyTarget();
        if (verdict < VERDICT_ALLOW || verdict > VERDICT_BLOCK) revert InvalidVerdict();

        // Fail-closed ERC-8004 existence & anti-self-attestation checks.
        _enforceNotSelfOrUnknown(targetAgentId, msg.sender);

        attestationId = computeAttestationId(msg.sender, targetAgentId, targetUrlHash, nonce);
        if (attestations[attestationId].timestamp != 0) revert AttestationAlreadyExists();

        uint32 epochBucket = uint32(block.timestamp / 1 days);

        if (hasAddressRatedAgentInEpoch[epochBucket][targetAgentId][msg.sender]) {
            revert DuplicateRatingInEpoch();
        }
        hasAddressRatedAgentInEpoch[epochBucket][targetAgentId][msg.sender] = true;

        (bool isSelfHuman, uint256 selfId, uint256 humanNullifier) = checkSelfVerification(msg.sender);
        if (isSelfHuman) {
            // Invariant enforced by checkSelfVerification: isSelfHuman implies humanNullifier != 0.
            if (hasHumanRatedAgentInEpoch[epochBucket][targetAgentId][humanNullifier]) {
                revert DuplicateRatingInEpoch();
            }
            hasHumanRatedAgentInEpoch[epochBucket][targetAgentId][humanNullifier] = true;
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

        TargetStats storage st = _agentStats[targetAgentId];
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
            targetAgentId,
            targetUrlHash,
            msg.sender,
            verdict,
            riskFlags,
            evidenceHash,
            isSelfHuman,
            selfId
        );
    }

    // -------------------------------------------------------------------------
    // Fail-closed Self verification & non-reverting read summary
    // -------------------------------------------------------------------------
    /// @notice Checks full Self Agent ID validity: registered + fresh proof + official provider + non-zero nullifier.
    /// @dev Fails closed on any revert, zero provider, provider mismatch, or zero nullifier.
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

                    // Fail-closed official Self Hub provider check.
                    bool providerOk = false;
                    try selfAgentRegistry.getProofProvider(aid) returns (address prov) {
                        try selfAgentRegistry.selfProofProvider() returns (address expected) {
                            if (expected != address(0) && prov == expected) {
                                providerOk = true;
                            }
                        } catch {}
                    } catch {}
                    if (!providerOk) return (false, aid, 0);

                    // Fail-closed humanNullifier check: zero or reverting nullifier is NOT self-verified.
                    try selfAgentRegistry.getHumanNullifier(aid) returns (uint256 n) {
                        if (n == 0) return (false, aid, 0);
                        return (true, aid, n);
                    } catch {
                        return (false, aid, 0);
                    }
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

    /// @notice Never-reverting trust summary keyed strictly by targetAgentId.
    function getTargetTrustSummary(uint256 targetAgentId, address candidateSelfAddr)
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
            stats = _agentStats[targetAgentId];
        }
        if (candidateSelfAddr != address(0)) {
            (selfHumanBacked, selfAgentId, ) = checkSelfVerification(candidateSelfAddr);
        }
    }

    function _enforceNotSelfOrUnknown(uint256 targetAgentId, address caller) internal view {
        (bool okOwner, address targetOwner) = _safeERC8004Owner(targetAgentId);
        if (!okOwner) revert UnknownAgent();
        if (targetOwner == caller) revert SelfAttestationNotAllowed();

        // Fail-closed agentWallet lookup: prevents gas-griefing or reverting identity contracts
        // from silently skipping the agentWallet self-attestation check.
        (bool okWallet, address targetWallet) = _safeERC8004Wallet(targetAgentId);
        if (!okWallet) revert AgentWalletLookupFailed();
        if (targetWallet != address(0) && targetWallet == caller) revert SelfAttestationNotAllowed();
    }

    function _safeERC8004Owner(uint256 agentId) internal view returns (bool ok, address ownerAddr) {
        try erc8004Identity.ownerOf(agentId) returns (address a) {
            return (a != address(0), a);
        } catch {
            return (false, address(0));
        }
    }

    /// @dev Returns ok=true whenever getAgentWallet succeeds (even if wallet == address(0));
    ///      returns ok=false only if the external call reverts.
    function _safeERC8004Wallet(uint256 agentId) internal view returns (bool ok, address walletAddr) {
        try erc8004Identity.getAgentWallet(agentId) returns (address a) {
            return (true, a);
        } catch {
            return (false, address(0));
        }
    }
}
