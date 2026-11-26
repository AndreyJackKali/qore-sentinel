import { describe, expect, it } from "vitest";
import { parseEther, type Address, type Hex } from "viem";
import { DIANA_CONFIG, createDianaPublicClient } from "../src/config.js";
import {
  createVerifiedMlDsaKeypair,
  deriveHybridIdentity,
  resolveUnifiedAddress,
} from "../src/pq-identity.js";
import {
  createAndVerifySiwqSession,
  signAgentIntent,
  verifyAgentIntentOffchain,
  verifyAgentIntentOnchain,
} from "../src/authenticated-intent.js";
import {
  buildAgentSmartAccountPlan,
  buildScopedEvmWindowPlan,
  fetchLiveDianaTelemetry,
} from "../src/window-and-aa.js";
import { evaluateFirewallIntent, scanQuantumThreatExposure } from "../src/threat-scanner.js";

const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DEMO_VAULT = "0x5e0710e100000000000000000000000000009800" as Address;

describe("QoreSentinel Post-Quantum Identity & Messaging (@qorechain/sdk + @qorechain/qoresign)", () => {
  it("derives unified qor1 / 0x / SVM identity with 2592-byte ML-DSA-87 keypair", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0, "Owner");
    expect(owner.qorAddress.startsWith("qor1")).toBe(true);
    expect(owner.evmAddress.startsWith("0x")).toBe(true);
    expect(owner.pqKey.publicKey.length).toBe(2592);

    const resolved = resolveUnifiedAddress(owner.evmAddress);
    expect(resolved.cosmos).toBe(owner.qorAddress);
    expect(resolved.evm.toLowerCase()).toBe(owner.evmAddress.toLowerCase());
  });

  it("generates and self-verifies an ephemeral ML-DSA-87 keypair via @qorechain/sdk", () => {
    const kp = createVerifiedMlDsaKeypair();
    expect(kp.publicKeyBytes).toBe(2592);
    expect(kp.expectedSignatureBytes).toBe(4627);
    expect(kp.selfTestPassed).toBe(true);
  });

  it("signs and verifies a hybrid secp256k1 + ML-DSA-87 agent intent and rejects tampering", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0);
    const agent = await deriveHybridIdentity(TEST_MNEMONIC, 1);

    const envelope = signAgentIntent(
      {
        version: "qoresen-intent-v1",
        intentId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        chainId: DIANA_CONFIG.chainId,
        evmChainId: DIANA_CONFIG.evmChainId,
        vaultAddress: DEMO_VAULT,
        agentQorAddress: agent.qorAddress,
        agentEvmAddress: agent.evmAddress,
        target: DIANA_CONFIG.fUsdEvmAddress,
        selector: "0xa9059cbb",
        valueWei: parseEther("1.25").toString(),
        nonce: 7,
        expiresAt: "2026-12-02T23:59:00.000Z",
        memo: "Test bill settlement",
      },
      owner
    );

    expect(envelope.signature.signatureType).toBe("ml-dsa-87-hybrid");
    expect((envelope.pqSignatureHex.length - 2) / 2).toBe(4627);

    const ok = verifyAgentIntentOffchain(envelope, owner.pqKey.publicKey);
    expect(ok.valid).toBe(true);

    // Tamper canonical payload -> must fail verification
    const tampered = {
      ...envelope,
      canonicalPayload: envelope.canonicalPayload.replace("Test bill settlement", "Drained wallet!"),
    };
    const bad = verifyAgentIntentOffchain(tampered, owner.pqKey.publicKey);
    expect(bad.valid).toBe(false);
  });

  it("creates and verifies a hybrid Sign In With QoreChain (SIWQ) session", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0);
    const session = createAndVerifySiwqSession(owner, {
      domain: "qore-sentinel.local",
      uri: "https://qore-sentinel.local/auth",
      nonce: "nonce9800qday",
      statement: "Control plane auth",
    });

    expect(session.signature.signatureType).toBe("ml-dsa-87-hybrid");
    expect(session.verifiedFields.address).toBe(owner.qorAddress);
    expect(session.verifiedFields.chainId).toBe("qorechain-diana");
  });
});

describe("Scoped EVM Windows & AbstractAccount Spending Rules (@qorechain/evm + @qorechain/sdk)", () => {
  it("computes exact uqor window bounds and strips read-only PQC precompiles from allowedTargets", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0);
    const plan = buildScopedEvmWindowPlan({
      senderQor: owner.qorAddress,
      durationMinutes: 30,
      maxTxs: 4,
      perTxValueWei: parseEther("2"),
      perTxGasLimit: 200_000n,
      maxFeePerGasWei: 150_000_000_000n,
      allowedTargets: [DEMO_VAULT, DIANA_CONFIG.precompiles.pqcVerify],
    });

    expect(plan.blocks).toBe(360n);
    expect(plan.maxTxs).toBe(4n);
    expect(plan.evmWindowMsg.typeUrl).toBe("/qorechain.pqc.v1.MsgOpenEVMWindow");
    expect(plan.evmWindowMsg.value.allowedTargets).toEqual([DEMO_VAULT]);
    expect(plan.warnings.length).toBe(1);
    expect(plan.maxValueUqor).toBeGreaterThan(8_000_000n); // > 8 QOR including gas headroom
    expect(plan.closeWindowMsg.typeUrl).toBe("/qorechain.pqc.v1.MsgCloseEVMWindow");
  });

  it("builds verified AbstractAccount authenticator link + bounded spending rules and refuses 'all'", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0);
    const agent = await deriveHybridIdentity(TEST_MNEMONIC, 1);
    const agentPrivHex = `0x${Buffer.from(agent.classicalKey.privateKey).toString("hex")}` as Hex;

    const plan = buildAgentSmartAccountPlan({
      ownerQor: owner.qorAddress,
      agentPrivateKeyHex: agentPrivHex,
      agentLabel: "dca-agent",
      permissions: ["evm"],
      expiryDays: 14,
      perTxLimitUqor: 3_000_000n,
      dailyLimitUqor: 12_000_000n,
      allowedDenoms: ["uqor", `erc20/${DIANA_CONFIG.fUsdEvmAddress.toLowerCase()}`],
      allowedEvmCalls: [`${DEMO_VAULT.toLowerCase()}:0x2e1a7d4d`],
    });

    expect(plan.possessionProofVerified).toBe(true);
    expect(plan.messages.map((m) => m.typeUrl)).toEqual([
      "/qorechain.abstractaccount.v1.MsgUpdateSpendingRules",
      "/qorechain.abstractaccount.v1.MsgRegisterAuthenticator",
    ]);
    expect(plan.revokeMsg.typeUrl).toBe("/qorechain.abstractaccount.v1.MsgRevokeAuthenticator");
    expect(plan.sampleExecuteEvmMsg.typeUrl).toBe("/qorechain.abstractaccount.v1.MsgExecuteEVM");

    // Must refuse overly broad 'all' permission
    expect(() =>
      buildAgentSmartAccountPlan({
        ownerQor: owner.qorAddress,
        agentPrivateKeyHex: agentPrivHex,
        agentLabel: "rogue",
        permissions: ["all"],
        expiryDays: 7,
        perTxLimitUqor: 1_000_000n,
        dailyLimitUqor: 2_000_000n,
        allowedDenoms: ["uqor"],
        allowedEvmCalls: [],
      })
    ).toThrow(/all/);
  });
});

describe("Quantum Threat Exposure Scanner & Q-Day Policy Firewall", () => {
  it("scores fully hardened QoreSentinel posture at 100/100 and exposed ECDSA posture as CRITICAL", () => {
    const hardened = scanQuantumThreatExposure({
      hasRegisteredMlDsaKey: true,
      evmWindowScoped: true,
      evmWindowHasTargetAllowlist: true,
      evmWindowBlocks: 360,
      hasBoundedSpendingRules: true,
      usesHybridAuthenticatedMessaging: true,
      contractEnforcesPqcVerify: true,
      ecdsaKeyExposedInHotAgent: false,
    });
    expect(hardened.score).toBe(100);
    expect(hardened.grade).toBe("Q-DAY READY");
    expect(hardened.hndlExposureLevel).toBe("MINIMAL");

    const exposed = scanQuantumThreatExposure({
      hasRegisteredMlDsaKey: false,
      evmWindowScoped: false,
      evmWindowHasTargetAllowlist: false,
      evmWindowBlocks: 17280,
      hasBoundedSpendingRules: false,
      usesHybridAuthenticatedMessaging: false,
      contractEnforcesPqcVerify: false,
      ecdsaKeyExposedInHotAgent: true,
    });
    expect(exposed.score).toBe(0);
    expect(exposed.grade).toBe("CRITICAL");
    expect(exposed.hndlExposureLevel).toBe("SEVERE");
  });

  it("blocks Q-Day ECDSA policy escalation and enforces high-value ML-DSA co-signing", () => {
    const policy = {
      frozen: false,
      perTxCapQor: 5,
      dailyCapQor: 10,
      dailySpentQor: 2,
      txLimit: 5,
      txUsed: 1,
      pqCosignThresholdQor: 2,
      allowedTargets: [DIANA_CONFIG.fUsdEvmAddress],
      allowedSelectors: ["0xa9059cbb" as Hex],
    };

    const qdayAttack = evaluateFirewallIntent(policy, {
      actionType: "policy_escalation",
      amountQor: 100,
      target: DIANA_CONFIG.fUsdEvmAddress,
      selector: "0xa9059cbb",
      hasValidMlDsaSignature: false,
      ecdsaCompromisedAttack: true,
    });
    expect(qdayAttack.allowed).toBe(false);
    expect(qdayAttack.layer).toBe("PQC_PRECOMPILE_0A01");

    const highNoSig = evaluateFirewallIntent(policy, {
      actionType: "agent_intent",
      amountQor: 3.5,
      target: DIANA_CONFIG.fUsdEvmAddress,
      selector: "0xa9059cbb",
      hasValidMlDsaSignature: false,
      ecdsaCompromisedAttack: false,
    });
    expect(highNoSig.allowed).toBe(false);

    const highWithSig = evaluateFirewallIntent(policy, {
      actionType: "agent_intent",
      amountQor: 3.5,
      target: DIANA_CONFIG.fUsdEvmAddress,
      selector: "0xa9059cbb",
      hasValidMlDsaSignature: true,
      ecdsaCompromisedAttack: false,
    });
    expect(highWithSig.allowed).toBe(true);
    expect(highWithSig.pqCosigned).toBe(true);
  });
});

const runLive = process.env.QORE_LIVE_TESTS === "1";

describe.skipIf(!runLive)("Live QoreChain Diana Testnet Integration (chainId 9800)", () => {
  it("verifies real ML-DSA-87 signature on-chain via 0x...0a01 and fetches Diana telemetry", async () => {
    const owner = await deriveHybridIdentity(TEST_MNEMONIC, 0);
    const agent = await deriveHybridIdentity(TEST_MNEMONIC, 1);

    const envelope = signAgentIntent(
      {
        version: "qoresen-intent-v1",
        intentId: "0x2222222222222222222222222222222222222222222222222222222222229800",
        chainId: DIANA_CONFIG.chainId,
        evmChainId: DIANA_CONFIG.evmChainId,
        vaultAddress: DEMO_VAULT,
        agentQorAddress: agent.qorAddress,
        agentEvmAddress: agent.evmAddress,
        target: DIANA_CONFIG.fUsdEvmAddress,
        selector: "0xa9059cbb",
        valueWei: parseEther("2.5").toString(),
        nonce: 1,
        expiresAt: "2026-12-02T23:59:00.000Z",
        memo: "Live Diana 0x0a01 integration verification",
      },
      owner
    );

    const client = createDianaPublicClient();
    const [telemetry, onchain] = await Promise.all([
      fetchLiveDianaTelemetry(),
      verifyAgentIntentOnchain(client, envelope),
    ]);

    expect(telemetry.evmChainId).toBe(9800);
    expect(BigInt(telemetry.blockNumber)).toBeGreaterThan(0n);
    expect(telemetry.activeStaticPrecompiles.map((a) => a.toLowerCase())).toContain(
      "0x0000000000000000000000000000000000000a01"
    );
    expect(onchain.valid).toBe(true);
    expect(onchain.tamperRejected).toBe(true);
  }, 20_000);
});
