// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IQorePQC, QorePrecompiles} from "./interfaces/IQorePQC.sol";

/// @title QoreSentinelVault
/// @notice Post-Quantum Autonomous Treasury & Agent Policy Firewall for QoreChain Diana (chainId 9800).
/// @dev Combines on-chain autonomous agent spending limits (per-tx cap, rolling 24h daily cap,
///      transaction count limit, expiry window, target & function-selector allowlists) with
///      mandatory ML-DSA-87 post-quantum authorization verified via QoreChain's native
///      pqcVerify (0x...0a01) and pqcKeyStatus (0x...0a02) precompiles.
///
///      Q-Day Threat Model:
///      Even if an attacker recovers the owner's classical secp256k1 private key, they CANNOT
///      register rogue agents, raise spending limits, unfreeze the circuit breaker, or migrate
///      treasury funds without producing a valid domain-separated ML-DSA-87 signature over
///      QoreSign's `"qorechain-msg-v1|<chainId>|"` namespace.
contract QoreSentinelVault {
    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------
    error UnauthorizedCaller();
    error VaultFrozen();
    error VaultNotFrozen();
    error ReentrancyBlocked();
    error InvalidZeroAddress();
    error InvalidPolicyBounds();
    error InvalidPqPubkey();
    error InvalidPqSignature();
    error PqKeyNotRegisteredOnChain(address account);
    error ExpiredDeadline(uint256 deadline, uint256 nowTs);
    error AgentNotActive(address agent);
    error AgentPolicyExpired(uint256 validUntil, uint256 nowTs);
    error TxLimitExceeded(uint32 used, uint32 limit);
    error PerTxCapExceeded(uint256 amount, uint256 cap);
    error DailyCapExceeded(uint256 projected, uint256 cap);
    error TargetNotAllowed(address target);
    error SelectorNotAllowed(bytes4 selector);
    error NativeTransferNotAllowed();
    error IntentAlreadyExecuted(bytes32 intentId);
    error InsufficientVaultBalance(uint256 requested, uint256 available);
    error ExecutionFailed(bytes returnData);

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------
    struct AgentPolicy {
        bool active;
        bool allowNativeTransfers;
        uint32 txLimit;
        uint32 txUsed;
        uint64 validUntil;
        uint64 windowStart;
        uint256 perTxCapWei;
        uint256 dailyCapWei;
        uint256 dailySpentWei;
        uint256 requirePqAttestationAboveWei;
    }

    struct AgentPolicyInput {
        address agent;
        bool active;
        bool allowNativeTransfers;
        uint32 txLimit;
        uint64 validUntil;
        uint256 perTxCapWei;
        uint256 dailyCapWei;
        uint256 requirePqAttestationAboveWei;
        address[] allowedTargets;
        bytes4[] allowedSelectors;
    }

    struct PqProof {
        bytes pubkey;
        bytes signature;
        uint256 deadline;
    }

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------
    address public immutable owner;
    address public guardian;
    string public qoreChainId;
    bytes32 public ownerPqPubkeyHash;
    bool public enforceOnChainKeyStatus;
    bool public frozen;
    uint256 public ownerPqNonce;
    uint256 private _locked = 1;

    mapping(address => AgentPolicy) public agentPolicies;
    mapping(address => mapping(address => bool)) public allowedTargets;
    mapping(address => mapping(bytes4 => bool)) public allowedSelectors;
    mapping(bytes32 => bool) public executedIntents;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
    event VaultFunded(address indexed sender, uint256 amount);
    event AgentPolicyConfigured(
        address indexed agent,
        bool active,
        uint256 perTxCapWei,
        uint256 dailyCapWei,
        uint32 txLimit,
        uint64 validUntil,
        uint256 requirePqAttestationAboveWei
    );
    event AgentRevoked(address indexed agent, address indexed by);
    event AgentIntentExecuted(
        bytes32 indexed intentId,
        address indexed agent,
        address indexed target,
        uint256 value,
        bytes4 selector,
        bool pqCosigned
    );
    event CircuitBreakerTriggered(address indexed triggeredBy, string reason);
    event VaultUnfrozen(uint256 indexed nonce, address indexed by);
    event TreasuryMigrated(address indexed pqSafeRecipient, uint256 amount, uint256 indexed nonce);
    event OwnerPqKeyRotated(bytes32 indexed oldKeyHash, bytes32 indexed newKeyHash, uint256 nonce);

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------
    modifier nonReentrant() {
        if (_locked != 1) revert ReentrancyBlocked();
        _locked = 2;
        _;
        _locked = 1;
    }

    modifier notFrozen() {
        if (frozen) revert VaultFrozen();
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------
    /// @param _owner Vault owner (unified QoreChain 0x/qor1 identity)
    /// @param _guardian Emergency watchtower/guardian able to freeze or revoke agents
    /// @param _ownerPqPubkeyHash keccak256 of the owner's ML-DSA-87 public key
    /// @param _qoreChainId Canonical QoreChain chain id string (e.g. "qorechain-diana")
    /// @param _enforceOnChainKeyStatus Whether to also query pqcKeyStatus(0x...0a02) for owner
    constructor(
        address _owner,
        address _guardian,
        bytes32 _ownerPqPubkeyHash,
        string memory _qoreChainId,
        bool _enforceOnChainKeyStatus
    ) {
        if (_owner == address(0) || _guardian == address(0)) revert InvalidZeroAddress();
        if (_ownerPqPubkeyHash == bytes32(0)) revert InvalidPqPubkey();

        owner = _owner;
        guardian = _guardian;
        ownerPqPubkeyHash = _ownerPqPubkeyHash;
        qoreChainId = _qoreChainId;
        enforceOnChainKeyStatus = _enforceOnChainKeyStatus;
    }

    receive() external payable {
        emit VaultFunded(msg.sender, msg.value);
    }

    // -------------------------------------------------------------------------
    // QoreSign-Compatible Domain-Separated Message Builders
    // -------------------------------------------------------------------------
    /// @notice Builds the exact QoreSign `"qorechain-msg-v1|<chainId>|<payload>"` bytes
    ///         expected by QoreChain's ML-DSA-87 `pqcVerify` precompile (0x...0a01).
    function buildQoreSignMessage(bytes memory payload) public view returns (bytes memory) {
        return abi.encodePacked("qorechain-msg-v1|", qoreChainId, "|", payload);
    }

    function computePolicyDigest(AgentPolicyInput calldata input, uint256 nonce, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 boundsHash = keccak256(
            abi.encode(
                input.active,
                input.allowNativeTransfers,
                input.txLimit,
                input.validUntil,
                input.perTxCapWei,
                input.dailyCapWei,
                input.requirePqAttestationAboveWei
            )
        );
        bytes32 allowlistHash = keccak256(
            abi.encode(
                keccak256(abi.encodePacked(input.allowedTargets)),
                keccak256(abi.encodePacked(input.allowedSelectors))
            )
        );
        return keccak256(
            abi.encode(
                "QORESENTINEL_SET_POLICY_V1",
                block.chainid,
                address(this),
                nonce,
                deadline,
                input.agent,
                boundsHash,
                allowlistHash
            )
        );
    }

    function computeIntentDigest(
        bytes32 intentId,
        address agent,
        address target,
        uint256 value,
        bytes calldata data,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "QORESENTINEL_AGENT_INTENT_V1",
                block.chainid,
                address(this),
                intentId,
                agent,
                target,
                value,
                keccak256(data),
                deadline
            )
        );
    }

    function computeUnfreezeDigest(uint256 nonce, uint256 deadline) public view returns (bytes32) {
        return keccak256(
            abi.encode("QORESENTINEL_UNFREEZE_V1", block.chainid, address(this), nonce, deadline)
        );
    }

    function computeMigrationDigest(
        address pqSafeRecipient,
        uint256 amount,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "QORESENTINEL_MIGRATE_V1",
                block.chainid,
                address(this),
                pqSafeRecipient,
                amount,
                nonce,
                deadline
            )
        );
    }

    // -------------------------------------------------------------------------
    // Post-Quantum Verified Owner Operations (Immune to Stolen ECDSA Key)
    // -------------------------------------------------------------------------
    /// @notice Configure or update an autonomous agent's spending & access policy.
    /// @dev Requires a valid ML-DSA-87 signature verified on-chain by precompile 0x...0a01.
    function configureAgentPolicy(AgentPolicyInput calldata input, PqProof calldata proof)
        external
    {
        if (input.agent == address(0)) revert InvalidZeroAddress();
        if (input.perTxCapWei == 0 || input.dailyCapWei == 0 || input.perTxCapWei > input.dailyCapWei) {
            revert InvalidPolicyBounds();
        }
        if (input.txLimit == 0 || input.validUntil <= block.timestamp) {
            revert InvalidPolicyBounds();
        }

        uint256 nonce = ownerPqNonce;
        bytes32 digest = computePolicyDigest(input, nonce, proof.deadline);
        _verifyOwnerPqProof(digest, proof);
        ownerPqNonce = nonce + 1;

        AgentPolicy storage p = agentPolicies[input.agent];
        p.active = input.active;
        p.allowNativeTransfers = input.allowNativeTransfers;
        p.txLimit = input.txLimit;
        p.txUsed = 0;
        p.validUntil = input.validUntil;
        p.windowStart = uint64(block.timestamp);
        p.perTxCapWei = input.perTxCapWei;
        p.dailyCapWei = input.dailyCapWei;
        p.dailySpentWei = 0;
        p.requirePqAttestationAboveWei = input.requirePqAttestationAboveWei;

        for (uint256 i = 0; i < input.allowedTargets.length; i++) {
            allowedTargets[input.agent][input.allowedTargets[i]] = true;
        }
        for (uint256 j = 0; j < input.allowedSelectors.length; j++) {
            allowedSelectors[input.agent][input.allowedSelectors[j]] = true;
        }

        emit AgentPolicyConfigured(
            input.agent,
            input.active,
            input.perTxCapWei,
            input.dailyCapWei,
            input.txLimit,
            input.validUntil,
            input.requirePqAttestationAboveWei
        );
    }

    /// @notice Unfreeze the vault after a circuit breaker event. Requires ML-DSA-87 proof.
    function unfreezeVault(PqProof calldata proof) external {
        if (!frozen) revert VaultNotFrozen();
        uint256 nonce = ownerPqNonce;
        bytes32 digest = computeUnfreezeDigest(nonce, proof.deadline);
        _verifyOwnerPqProof(digest, proof);
        ownerPqNonce = nonce + 1;
        frozen = false;
        emit VaultUnfrozen(nonce, msg.sender);
    }

    /// @notice Emergency treasury migration to a quantum-hardened account.
    /// @dev Enforces BOTH owner ML-DSA-87 proof (0x...0a01) AND recipient on-chain PQC key registration (0x...0a02).
    function migrateTreasury(address payable pqSafeRecipient, uint256 amount, PqProof calldata proof)
        external
        nonReentrant
    {
        if (pqSafeRecipient == address(0)) revert InvalidZeroAddress();
        if (amount > address(this).balance) {
            revert InsufficientVaultBalance(amount, address(this).balance);
        }

        // Verify recipient has an active ML-DSA-87 key registered on QoreChain via precompile 0x...0a02
        (bool registered, uint8 algoId,) =
            IQorePQC(QorePrecompiles.PQC_KEY_STATUS).pqcKeyStatus(pqSafeRecipient);
        if (!registered || algoId != QorePrecompiles.ALGO_ML_DSA_87) {
            revert PqKeyNotRegisteredOnChain(pqSafeRecipient);
        }

        uint256 nonce = ownerPqNonce;
        bytes32 digest = computeMigrationDigest(pqSafeRecipient, amount, nonce, proof.deadline);
        _verifyOwnerPqProof(digest, proof);
        ownerPqNonce = nonce + 1;

        (bool ok, bytes memory ret) = pqSafeRecipient.call{value: amount}("");
        if (!ok) revert ExecutionFailed(ret);

        emit TreasuryMigrated(pqSafeRecipient, amount, nonce);
    }

    // -------------------------------------------------------------------------
    // Fail-Safe Defensive Controls (Immediate Freeze / Revoke)
    // -------------------------------------------------------------------------
    /// @notice Trigger emergency circuit breaker. Callable by owner or guardian.
    function triggerCircuitBreaker(string calldata reason) external {
        if (msg.sender != owner && msg.sender != guardian) revert UnauthorizedCaller();
        frozen = true;
        emit CircuitBreakerTriggered(msg.sender, reason);
    }

    /// @notice Immediately revoke an agent's active status (fail-safe; re-enabling requires ML-DSA-87).
    function revokeAgent(address agent) external {
        if (msg.sender != owner && msg.sender != guardian) revert UnauthorizedCaller();
        agentPolicies[agent].active = false;
        emit AgentRevoked(agent, msg.sender);
    }

    // -------------------------------------------------------------------------
    // Autonomous Agent Execution Engine
    // -------------------------------------------------------------------------
    /// @notice Execute a scoped autonomous agent action subject to on-chain policy firewall.
    /// @dev When `value > policy.requirePqAttestationAboveWei`, an ML-DSA-87 co-signature is
    ///      required and verified live via QoreChain's `pqcVerify` precompile (0x...0a01).
    function executeAgentIntent(
        bytes32 intentId,
        address target,
        uint256 value,
        bytes calldata data,
        PqProof calldata optionalPqProof
    ) external nonReentrant notFrozen returns (bytes memory result) {
        AgentPolicy storage policy = agentPolicies[msg.sender];
        if (!policy.active) revert AgentNotActive(msg.sender);
        if (block.timestamp > policy.validUntil) {
            revert AgentPolicyExpired(policy.validUntil, block.timestamp);
        }
        if (executedIntents[intentId]) revert IntentAlreadyExecuted(intentId);
        if (policy.txUsed >= policy.txLimit) {
            revert TxLimitExceeded(policy.txUsed, policy.txLimit);
        }
        if (!allowedTargets[msg.sender][target]) revert TargetNotAllowed(target);

        bytes4 selector = bytes4(0);
        if (data.length >= 4) {
            selector = bytes4(data[:4]);
            if (!allowedSelectors[msg.sender][selector]) {
                revert SelectorNotAllowed(selector);
            }
        } else if (!policy.allowNativeTransfers) {
            revert NativeTransferNotAllowed();
        }

        if (value > policy.perTxCapWei) {
            revert PerTxCapExceeded(value, policy.perTxCapWei);
        }

        // Rolling 24-hour spending window
        if (block.timestamp >= uint256(policy.windowStart) + 1 days) {
            policy.windowStart = uint64(block.timestamp);
            policy.dailySpentWei = 0;
        }
        uint256 projectedDaily = policy.dailySpentWei + value;
        if (projectedDaily > policy.dailyCapWei) {
            revert DailyCapExceeded(projectedDaily, policy.dailyCapWei);
        }
        if (value > address(this).balance) {
            revert InsufficientVaultBalance(value, address(this).balance);
        }

        // High-value intents require live ML-DSA-87 co-signature via 0x...0a01
        bool pqCosigned = false;
        if (value > policy.requirePqAttestationAboveWei) {
            bytes32 digest =
                computeIntentDigest(intentId, msg.sender, target, value, data, optionalPqProof.deadline);
            _verifyOwnerPqProof(digest, optionalPqProof);
            pqCosigned = true;
        }

        // Checks-Effects-Interactions
        executedIntents[intentId] = true;
        policy.txUsed += 1;
        policy.dailySpentWei = projectedDaily;

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert ExecutionFailed(result);

        emit AgentIntentExecuted(intentId, msg.sender, target, value, selector, pqCosigned);
    }

    // -------------------------------------------------------------------------
    // View Helpers (PQC Status & Remaining Budgets)
    // -------------------------------------------------------------------------
    function checkAccountPqcStatus(address account)
        external
        view
        returns (bool registered, uint8 algorithmId, bytes memory pubkey)
    {
        return IQorePQC(QorePrecompiles.PQC_KEY_STATUS).pqcKeyStatus(account);
    }

    function remainingDailyAllowance(address agent) external view returns (uint256) {
        AgentPolicy storage p = agentPolicies[agent];
        if (!p.active || block.timestamp > p.validUntil) return 0;
        if (block.timestamp >= uint256(p.windowStart) + 1 days) {
            return p.dailyCapWei;
        }
        if (p.dailySpentWei >= p.dailyCapWei) return 0;
        return p.dailyCapWei - p.dailySpentWei;
    }

    // -------------------------------------------------------------------------
    // Internal ML-DSA-87 Verification via QoreChain Native Precompiles
    // -------------------------------------------------------------------------
    function _verifyOwnerPqProof(bytes32 digest, PqProof calldata proof) internal view {
        if (block.timestamp > proof.deadline) {
            revert ExpiredDeadline(proof.deadline, block.timestamp);
        }
        if (proof.pubkey.length == 0 || keccak256(proof.pubkey) != ownerPqPubkeyHash) {
            revert InvalidPqPubkey();
        }

        if (enforceOnChainKeyStatus) {
            (bool registered, uint8 algoId, bytes memory onChainPubkey) =
                IQorePQC(QorePrecompiles.PQC_KEY_STATUS).pqcKeyStatus(owner);
            if (
                !registered || algoId != QorePrecompiles.ALGO_ML_DSA_87
                    || keccak256(onChainPubkey) != ownerPqPubkeyHash
            ) {
                revert PqKeyNotRegisteredOnChain(owner);
            }
        }

        bytes memory prefixedMessage = buildQoreSignMessage(abi.encodePacked(digest));
        bool valid = IQorePQC(QorePrecompiles.PQC_VERIFY).pqcVerify(
            proof.pubkey, proof.signature, prefixedMessage
        );
        if (!valid) revert InvalidPqSignature();
    }
}
