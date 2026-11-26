// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {QoreSentinelVault} from "../src/QoreSentinelVault.sol";
import {MockTreasuryTarget} from "../src/MockTreasuryTarget.sol";
import {IQorePQC, QorePrecompiles} from "../src/interfaces/IQorePQC.sol";

/// @notice Deterministic mock of QoreChain's native ML-DSA-87 precompile (0x...0a01)
///         for Foundry local testing. Real ML-DSA-87 verification is also tested live
///         against Diana testnet 0x...0a01 in the Vitest integration suite.
contract MockPqcVerifyPrecompile {
    /// @dev Accepts deterministic test signature `keccak256("ML-DSA-87-MOCK", pubkey, message)`
    function pqcVerify(bytes calldata pubkey, bytes calldata signature, bytes calldata message)
        external
        pure
        returns (bool valid)
    {
        if (pubkey.length == 0 || signature.length < 32 || message.length == 0) return false;
        bytes32 expected = keccak256(abi.encodePacked("ML-DSA-87-MOCK", pubkey, message));
        bytes32 provided;
        assembly {
            provided := calldataload(signature.offset)
        }
        return provided == expected;
    }
}

/// @notice Deterministic mock of QoreChain's PQC key status precompile (0x...0a02).
contract MockPqcKeyStatusPrecompile {
    struct Record {
        bool registered;
        uint8 algorithmId;
        bytes pubkey;
    }

    mapping(address => Record) internal records;

    function setRecord(address account, bool registered, uint8 algoId, bytes calldata pubkey)
        external
    {
        records[account] = Record({registered: registered, algorithmId: algoId, pubkey: pubkey});
    }

    function pqcKeyStatus(address account)
        external
        view
        returns (bool registered, uint8 algorithmId, bytes memory pubkey)
    {
        Record storage r = records[account];
        return (r.registered, r.algorithmId, r.pubkey);
    }
}

contract QoreSentinelVaultTest is TestBase {
    QoreSentinelVault internal vault;
    MockTreasuryTarget internal target;

    address internal owner = address(0xA11CE);
    address internal guardian = address(0x60A7D);
    address internal agent = address(0xA6E07);
    address internal attacker = address(0xBAD00);
    address payable internal safeMigrationAddr = payable(address(0x5AFE1));
    address payable internal unsafeEcdsaOnlyAddr = payable(address(0x0EC05));

    bytes internal ownerPqPubkey = hex"deadbeef0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c";

    function setUp() public {
        vm.warp(1_764_170_000);

        // Etch QoreChain precompiles at their exact Diana addresses (0x...0a01 & 0x...0a02)
        MockPqcVerifyPrecompile verifyImpl = new MockPqcVerifyPrecompile();
        MockPqcKeyStatusPrecompile statusImpl = new MockPqcKeyStatusPrecompile();
        vm.etch(QorePrecompiles.PQC_VERIFY, address(verifyImpl).code);
        vm.etch(QorePrecompiles.PQC_KEY_STATUS, address(statusImpl).code);

        // Register ML-DSA-87 keys for owner and safeMigrationAddr on 0x...0a02
        MockPqcKeyStatusPrecompile(QorePrecompiles.PQC_KEY_STATUS).setRecord(
            owner, true, QorePrecompiles.ALGO_ML_DSA_87, ownerPqPubkey
        );
        MockPqcKeyStatusPrecompile(QorePrecompiles.PQC_KEY_STATUS).setRecord(
            safeMigrationAddr, true, QorePrecompiles.ALGO_ML_DSA_87, hex"11223344"
        );

        vault = new QoreSentinelVault(
            owner,
            guardian,
            keccak256(ownerPqPubkey),
            "qorechain-diana",
            true
        );
        target = new MockTreasuryTarget();
        vm.deal(address(vault), 100 ether);
    }

    function _mockSign(bytes32 digest) internal view returns (bytes memory) {
        bytes memory prefixed = vault.buildQoreSignMessage(abi.encodePacked(digest));
        bytes32 sigWord = keccak256(abi.encodePacked("ML-DSA-87-MOCK", ownerPqPubkey, prefixed));
        return abi.encodePacked(sigWord, bytes32(uint256(0x51a7)));
    }

    function _defaultPolicyInput() internal view returns (QoreSentinelVault.AgentPolicyInput memory) {
        address[] memory targets = new address[](1);
        targets[0] = address(target);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = MockTreasuryTarget.settleInvoice.selector;

        return QoreSentinelVault.AgentPolicyInput({
            agent: agent,
            active: true,
            allowNativeTransfers: false,
            txLimit: 3,
            validUntil: uint64(block.timestamp + 7 days),
            perTxCapWei: 5 ether,
            dailyCapWei: 10 ether,
            requirePqAttestationAboveWei: 2 ether,
            allowedTargets: targets,
            allowedSelectors: selectors
        });
    }

    function _configureDefaultAgent() internal {
        QoreSentinelVault.AgentPolicyInput memory input = _defaultPolicyInput();
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = vault.computePolicyDigest(input, vault.ownerPqNonce(), deadline);
        QoreSentinelVault.PqProof memory proof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: _mockSign(digest),
            deadline: deadline
        });
        vault.configureAgentPolicy(input, proof);
    }

    function _emptyProof() internal pure returns (QoreSentinelVault.PqProof memory) {
        return QoreSentinelVault.PqProof({pubkey: "", signature: "", deadline: 0});
    }

    // 1. Runtime bytecode contains exact QoreChain precompile addresses (0x...0a01 & 0x...0a02)
    function test_PrecompileIntegrationAndKeyStatus() public view {
        (bool registered, uint8 algoId, bytes memory pk) = vault.checkAccountPqcStatus(owner);
        assertTrue(registered, "owner should have registered ML-DSA-87 key");
        assertEq(uint256(algoId), uint256(QorePrecompiles.ALGO_ML_DSA_87), "algoId must be 1");
        assertEq(keccak256(pk), keccak256(ownerPqPubkey), "pubkey hash mismatch");
    }

    // 2. Normal autonomous agent execution within limits (no ML-DSA co-sign needed <= 2 QOR)
    function test_AutonomousAgentExecutesWithinLimits() public {
        _configureDefaultAgent();

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-2026-001")
        );
        vm.prank(agent);
        vault.executeAgentIntent(keccak256("intent-1"), address(target), 1.5 ether, callData, _emptyProof());

        assertEq(target.totalPaid(), 1.5 ether, "target should receive 1.5 ether");
        assertEq(target.paymentCount(), 1, "paymentCount should be 1");
        assertEq(vault.remainingDailyAllowance(agent), 8.5 ether, "remaining daily allowance mismatch");
    }

    // 3. Per-tx spending cap enforced on-chain
    function test_RevertsWhenExceedingPerTxCap() public {
        _configureDefaultAgent();

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-BIG")
        );
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.PerTxCapExceeded.selector, 6 ether, 5 ether)
        );
        vault.executeAgentIntent(keccak256("intent-big"), address(target), 6 ether, callData, _emptyProof());
    }

    // 4. High-value intent (> 2 QOR) requires live ML-DSA-87 co-signature via 0x...0a01
    function test_HighValueIntentRequiresMlDsaCosignature() public {
        _configureDefaultAgent();

        bytes32 intentId = keccak256("intent-high-1");
        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-HIGH")
        );

        // Without ML-DSA-87 proof -> reverts
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.ExpiredDeadline.selector, 0, block.timestamp)
        );
        vault.executeAgentIntent(intentId, address(target), 3 ether, callData, _emptyProof());

        // With valid ML-DSA-87 co-signature -> succeeds
        uint256 deadline = block.timestamp + 15 minutes;
        bytes32 digest = vault.computeIntentDigest(intentId, agent, address(target), 3 ether, callData, deadline);
        QoreSentinelVault.PqProof memory proof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: _mockSign(digest),
            deadline: deadline
        });

        vm.prank(agent);
        vault.executeAgentIntent(intentId, address(target), 3 ether, callData, proof);
        assertEq(target.totalPaid(), 3 ether, "high-value co-signed intent should succeed");
    }

    // 5. Rolling 24-hour daily cap + automatic reset after 24h
    function test_DailyCapEnforcedAndResetsAfter24Hours() public {
        _configureDefaultAgent();

        // Raise txLimit to 10 so we isolate daily cap
        QoreSentinelVault.AgentPolicyInput memory input = _defaultPolicyInput();
        input.txLimit = 10;
        input.requirePqAttestationAboveWei = 5 ether;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = vault.computePolicyDigest(input, vault.ownerPqNonce(), deadline);
        vault.configureAgentPolicy(
            input,
            QoreSentinelVault.PqProof({pubkey: ownerPqPubkey, signature: _mockSign(digest), deadline: deadline})
        );

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-DAY")
        );

        vm.startPrank(agent);
        vault.executeAgentIntent(keccak256("d1"), address(target), 5 ether, callData, _emptyProof());
        vault.executeAgentIntent(keccak256("d2"), address(target), 5 ether, callData, _emptyProof());

        // 3rd tx in same 24h window exceeds 10 ether daily cap
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.DailyCapExceeded.selector, 11 ether, 10 ether)
        );
        vault.executeAgentIntent(keccak256("d3"), address(target), 1 ether, callData, _emptyProof());

        // Advance 24 hours -> window resets
        vm.warp(block.timestamp + 1 days);
        vault.executeAgentIntent(keccak256("d4"), address(target), 4 ether, callData, _emptyProof());
        vm.stopPrank();

        assertEq(target.totalPaid(), 14 ether, "post-reset execution should succeed");
    }

    // 6. Disallowed target contract blocked
    function test_BlocksDisallowedTarget() public {
        _configureDefaultAgent();
        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-X")
        );

        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.TargetNotAllowed.selector, attacker)
        );
        vault.executeAgentIntent(keccak256("bad-target"), attacker, 1 ether, callData, _emptyProof());
    }

    // 7. Disallowed function selector blocked (e.g. dangerousDrain)
    function test_BlocksDisallowedSelector() public {
        _configureDefaultAgent();
        bytes memory drainData = abi.encodeWithSelector(
            MockTreasuryTarget.dangerousDrain.selector, payable(attacker)
        );

        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                QoreSentinelVault.SelectorNotAllowed.selector, MockTreasuryTarget.dangerousDrain.selector
            )
        );
        vault.executeAgentIntent(keccak256("bad-sel"), address(target), 1 ether, drainData, _emptyProof());
    }

    // 8. Transaction count cap and replay protection
    function test_BlocksTxLimitAndIntentReplay() public {
        _configureDefaultAgent();
        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-R")
        );

        vm.startPrank(agent);
        vault.executeAgentIntent(keccak256("r1"), address(target), 1 ether, callData, _emptyProof());

        // Replay exact same intentId -> reverts
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.IntentAlreadyExecuted.selector, keccak256("r1"))
        );
        vault.executeAgentIntent(keccak256("r1"), address(target), 1 ether, callData, _emptyProof());

        vault.executeAgentIntent(keccak256("r2"), address(target), 1 ether, callData, _emptyProof());
        vault.executeAgentIntent(keccak256("r3"), address(target), 1 ether, callData, _emptyProof());

        // 4th tx exceeds txLimit = 3
        vm.expectRevert(abi.encodeWithSelector(QoreSentinelVault.TxLimitExceeded.selector, 3, 3));
        vault.executeAgentIntent(keccak256("r4"), address(target), 1 ether, callData, _emptyProof());
        vm.stopPrank();
    }

    // 9. Policy expiration enforced
    function test_BlocksExpiredPolicy() public {
        _configureDefaultAgent();
        uint256 validUntil = block.timestamp + 7 days;
        uint256 expiredNow = block.timestamp + 8 days;
        vm.warp(expiredNow);

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-EXP")
        );
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.AgentPolicyExpired.selector, validUntil, expiredNow)
        );
        vault.executeAgentIntent(keccak256("exp-1"), address(target), 1 ether, callData, _emptyProof());
    }

    // 9b. Revoking agent immediately blocks execution
    function test_RevokeAgentImmediatelyBlocksExecution() public {
        _configureDefaultAgent();
        vm.prank(guardian);
        vault.revokeAgent(agent);

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-REV")
        );
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(QoreSentinelVault.AgentNotActive.selector, agent));
        vault.executeAgentIntent(keccak256("rev-1"), address(target), 1 ether, callData, _emptyProof());
    }

    // 9c. Native transfer blocked when allowNativeTransfers == false
    function test_BlocksNativeTransferWhenDisabled() public {
        _configureDefaultAgent();
        vm.prank(agent);
        vm.expectRevert(QoreSentinelVault.NativeTransferNotAllowed.selector);
        vault.executeAgentIntent(keccak256("nat-1"), address(target), 1 ether, "", _emptyProof());
    }

    // 10. Q-DAY DRILL SIMULATION: Attacker steals owner's classical ECDSA key!
    function test_QDayDrill_StolenOwnerEcdsaKeyCannotEscalateOrDrain() public {
        _configureDefaultAgent();

        // Attacker impersonates `owner` (has classical secp256k1 key) and tries to grant themselves 100 QOR cap
        address[] memory badTargets = new address[](1);
        badTargets[0] = attacker;
        bytes4[] memory badSelectors = new bytes4[](0);
        QoreSentinelVault.AgentPolicyInput memory rogue = QoreSentinelVault.AgentPolicyInput({
            agent: attacker,
            active: true,
            allowNativeTransfers: true,
            txLimit: 100,
            validUntil: uint64(block.timestamp + 30 days),
            perTxCapWei: 100 ether,
            dailyCapWei: 100 ether,
            requirePqAttestationAboveWei: 100 ether,
            allowedTargets: badTargets,
            allowedSelectors: badSelectors
        });

        QoreSentinelVault.PqProof memory forgedProof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000",
            deadline: block.timestamp + 1 hours
        });

        vm.prank(owner); // Classical ECDSA owner compromised!
        vm.expectRevert(QoreSentinelVault.InvalidPqSignature.selector);
        vault.configureAgentPolicy(rogue, forgedProof);

        // Attacker also tries to migrate treasury with forged ML-DSA-87 sig
        vm.prank(owner);
        vm.expectRevert(QoreSentinelVault.InvalidPqSignature.selector);
        vault.migrateTreasury(safeMigrationAddr, 100 ether, forgedProof);

        // Vault still holds all 100 ether!
        assertEq(address(vault).balance, 100 ether, "Q-Day attacker must not drain a single wei");
    }

    // 11. Circuit breaker freeze + ML-DSA-87 unfreeze
    function test_CircuitBreakerFreezeAndPqUnfreeze() public {
        _configureDefaultAgent();

        // Guardian triggers emergency freeze
        vm.prank(guardian);
        vault.triggerCircuitBreaker("Anomalous ECDSA key leak detected");
        assertTrue(vault.frozen(), "vault should be frozen");

        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-FRZ")
        );
        vm.prank(agent);
        vm.expectRevert(QoreSentinelVault.VaultFrozen.selector);
        vault.executeAgentIntent(keccak256("frz-1"), address(target), 1 ether, callData, _emptyProof());

        // Compromised ECDSA owner cannot unfreeze with bad signature
        QoreSentinelVault.PqProof memory badProof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: hex"1234567890123456789012345678901234567890123456789012345678901234",
            deadline: block.timestamp + 1 hours
        });
        vm.prank(owner);
        vm.expectRevert(QoreSentinelVault.InvalidPqSignature.selector);
        vault.unfreezeVault(badProof);

        // Legitimate ML-DSA-87 owner unfreezes
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = vault.computeUnfreezeDigest(vault.ownerPqNonce(), deadline);
        vault.unfreezeVault(
            QoreSentinelVault.PqProof({pubkey: ownerPqPubkey, signature: _mockSign(digest), deadline: deadline})
        );
        assertFalse(vault.frozen(), "vault should be unfrozen after valid ML-DSA-87 proof");
    }

    // 12. Treasury migration enforces recipient ML-DSA-87 key registration on 0x...0a02
    function test_TreasuryMigrationRequiresRecipientPqRegistration() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 badDigest =
            vault.computeMigrationDigest(unsafeEcdsaOnlyAddr, 50 ether, vault.ownerPqNonce(), deadline);
        QoreSentinelVault.PqProof memory badDestProof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: _mockSign(badDigest),
            deadline: deadline
        });

        // Destination has NO ML-DSA-87 key registered on 0x...0a02 -> REVERTS
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.PqKeyNotRegisteredOnChain.selector, unsafeEcdsaOnlyAddr)
        );
        vault.migrateTreasury(unsafeEcdsaOnlyAddr, 50 ether, badDestProof);

        // Destination HAS ML-DSA-87 key registered on 0x...0a02 -> SUCCEEDS
        bytes32 okDigest =
            vault.computeMigrationDigest(safeMigrationAddr, 50 ether, vault.ownerPqNonce(), deadline);
        QoreSentinelVault.PqProof memory okProof = QoreSentinelVault.PqProof({
            pubkey: ownerPqPubkey,
            signature: _mockSign(okDigest),
            deadline: deadline
        });
        vault.migrateTreasury(safeMigrationAddr, 50 ether, okProof);
        assertEq(safeMigrationAddr.balance, 50 ether, "migrated funds should reach PQ-safe account");
    }

    // 13. Fuzz test: agent can NEVER spend more than perTxCapWei without revert
    function testFuzz_NeverExceedsPerTxCap(uint256 rawAmount) public {
        _configureDefaultAgent();
        uint256 amount = (rawAmount % 90 ether) + 5 ether + 1;
        bytes memory callData = abi.encodeWithSelector(
            MockTreasuryTarget.settleInvoice.selector, keccak256("INV-FUZZ")
        );

        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(QoreSentinelVault.PerTxCapExceeded.selector, amount, 5 ether)
        );
        vault.executeAgentIntent(keccak256(abi.encodePacked("fuzz", amount)), address(target), amount, callData, _emptyProof());
    }
}
