import { parseEther, type Address, type Hex } from "viem";
import { createDianaPublicClient, DIANA_CONFIG } from "./config.js";
import { deriveHybridIdentity } from "./pq-identity.js";
import {
  createAndVerifySiwqSession,
  signAgentIntent,
  verifyAgentIntentOffchain,
  verifyAgentIntentOnchain,
} from "./authenticated-intent.js";
import {
  buildAgentSmartAccountPlan,
  buildScopedEvmWindowPlan,
  fetchLiveDianaTelemetry,
} from "./window-and-aa.js";
import { evaluateFirewallIntent, scanQuantumThreatExposure } from "./threat-scanner.js";

// Well-known BIP-39 test mnemonic used ONLY for offline/demo vector generation (zero mainnet funds)
const DEMO_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

async function main() {
  console.log("=================================================================");
  console.log("  QoreSentinel — Post-Quantum Autonomous Agent Policy Firewall");
  console.log("  Target Network: QoreChain Diana Testnet (EVM chainId: 9800)");
  console.log("=================================================================\n");

  const owner = await deriveHybridIdentity(DEMO_MNEMONIC, 0, "Treasury Owner");
  const agent = await deriveHybridIdentity(DEMO_MNEMONIC, 1, "Bill-Pay AI Agent");

  console.log("[1] Unified Hybrid Identities (@qorechain/sdk + @qorechain/qoresign)");
  console.log(`    Owner qor1 : ${owner.qorAddress}`);
  console.log(`    Owner 0x   : ${owner.evmAddress}`);
  console.log(`    Owner ML-DSA-87 pubkey : ${owner.pqKey.publicKey.length} bytes (sha256: ${owner.pqPubkeySha256.slice(0, 16)}...)`);
  console.log(`    Agent qor1 : ${agent.qorAddress}`);
  console.log(`    Agent 0x   : ${agent.evmAddress}\n`);

  const vaultAddress = "0x5e0710e100000000000000000000000000009800" as Address;
  const intent = {
    version: "qoresen-intent-v1" as const,
    intentId: "0x1111111111111111111111111111111111111111111111111111111111110001",
    chainId: DIANA_CONFIG.chainId,
    evmChainId: DIANA_CONFIG.evmChainId,
    vaultAddress,
    agentQorAddress: agent.qorAddress,
    agentEvmAddress: agent.evmAddress,
    target: DIANA_CONFIG.fUsdEvmAddress,
    selector: "0xa9059cbb" as Hex,
    valueWei: parseEther("2.5").toString(),
    nonce: 1,
    expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    memo: "Autonomous invoice settlement #INV-2026-042",
  };

  const envelope = signAgentIntent(intent, owner);
  const offchain = verifyAgentIntentOffchain(envelope, owner.pqKey.publicKey);
  const siwq = createAndVerifySiwqSession(owner, {
    domain: "qore-sentinel.qorechain.io",
    uri: "https://qore-sentinel.qorechain.io/agent-session",
    nonce: "qdaydemononce9800",
    statement: "Authorize QoreSentinel autonomous treasury firewall session on qorechain-diana",
  });

  console.log("[2] Hybrid Authenticated Messaging (@qorechain/qoresign)");
  console.log(`    Signature type   : ${envelope.signature.signatureType}`);
  console.log(`    ML-DSA-87 sig    : ${(envelope.pqSignatureHex.length - 2) / 2} bytes`);
  console.log(`    Off-chain verify : ${offchain.valid ? "VALID" : `FAILED (${offchain.error})`}`);
  console.log(`    SIWQ session     : VERIFIED (${siwq.verifiedFields.address})\n`);

  const windowPlan = buildScopedEvmWindowPlan({
    senderQor: owner.qorAddress,
    durationMinutes: 30,
    maxTxs: 5,
    perTxValueWei: parseEther("2.5"),
    perTxGasLimit: 250_000n,
    maxFeePerGasWei: 200_000_000_000n,
    allowedTargets: [vaultAddress],
  });

  const aaPlan = buildAgentSmartAccountPlan({
    ownerQor: owner.qorAddress,
    agentPrivateKeyHex: `0x${Buffer.from(agent.classicalKey.privateKey).toString("hex")}` as Hex,
    agentLabel: "invoice-agent-v1",
    permissions: ["evm"],
    expiryDays: 14,
    perTxLimitUqor: 5_000_000n, // 5 QOR
    dailyLimitUqor: 15_000_000n, // 15 QOR
    allowedDenoms: ["uqor", `erc20/${DIANA_CONFIG.fUsdEvmAddress.toLowerCase()}`],
    allowedEvmCalls: [`${vaultAddress.toLowerCase()}:0x2e1a7d4d`],
  });

  console.log("[3] Scoped EVM Window & AbstractAccount Spending Rules (@qorechain/evm + @qorechain/sdk)");
  console.log(`    EVM Window       : ${windowPlan.blocks} blocks, maxTxs=${windowPlan.maxTxs}, maxValue=${windowPlan.maxValueUqor} uqor`);
  console.log(`    Window target    : ${windowPlan.evmWindowMsg.value.allowedTargets.join(", ")}`);
  console.log(`    AA Link Msgs     : ${aaPlan.messages.map((m) => m.typeUrl).join(" -> ")}`);
  console.log(`    Possession proof : ${aaPlan.possessionProofVerified ? "VERIFIED" : "INVALID"}\n`);

  const audit = scanQuantumThreatExposure({
    hasRegisteredMlDsaKey: true,
    evmWindowScoped: true,
    evmWindowHasTargetAllowlist: true,
    evmWindowBlocks: Number(windowPlan.blocks),
    hasBoundedSpendingRules: true,
    usesHybridAuthenticatedMessaging: true,
    contractEnforcesPqcVerify: true,
    ecdsaKeyExposedInHotAgent: false,
  });

  const qdayDecision = evaluateFirewallIntent(
    {
      frozen: false,
      perTxCapQor: 5,
      dailyCapQor: 10,
      dailySpentQor: 1.5,
      txLimit: 5,
      txUsed: 1,
      pqCosignThresholdQor: 2,
      allowedTargets: [DIANA_CONFIG.fUsdEvmAddress],
      allowedSelectors: ["0xa9059cbb"],
    },
    {
      actionType: "policy_escalation",
      amountQor: 100,
      target: DIANA_CONFIG.fUsdEvmAddress,
      selector: "0xa9059cbb",
      hasValidMlDsaSignature: false,
      ecdsaCompromisedAttack: true,
    }
  );

  console.log("[4] Quantum Threat Exposure Scanner & Q-Day Drill Firewall");
  console.log(`    Readiness Score  : ${audit.score}/100 (${audit.grade}, HNDL: ${audit.hndlExposureLevel})`);
  console.log(`    Q-Day Attack Test: ${qdayDecision.allowed ? "BREACH" : "BLOCKED"} (${qdayDecision.layer}) — ${qdayDecision.reason}\n`);

  console.log("[5] Live QoreChain Diana Testnet Verification (https://evm-testnet.qore.host)");
  const client = createDianaPublicClient();
  const [telemetry, onchain] = await Promise.all([
    fetchLiveDianaTelemetry(),
    verifyAgentIntentOnchain(client, envelope),
  ]);
  console.log(`    Live Chain ID    : ${telemetry.evmChainId} (${telemetry.chainId})`);
  console.log(`    Live Block       : ${telemetry.blockNumber}`);
  console.log(`    Active PQC Precompiles: ${telemetry.activeStaticPrecompiles.join(", ")}`);
  console.log(`    LIVE pqcVerify(0x...0a01) valid intent    : ${onchain.valid}`);
  console.log(`    LIVE pqcVerify(0x...0a01) tampered reject : ${onchain.tamperRejected}`);
}

main().catch((err) => {
  console.error("QoreSentinel demo failed:", err);
  process.exit(1);
});
