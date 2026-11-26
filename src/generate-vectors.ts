import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { encodeFunctionData, parseEther, type Address, type Hex } from "viem";
import { IQORE_PQC_ABI } from "@qorechain/evm";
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
import { scanQuantumThreatExposure } from "./threat-scanner.js";

// Deterministic public demo mnemonic — NEVER holds mainnet funds
const DEMO_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

async function main() {
  const owner = await deriveHybridIdentity(DEMO_MNEMONIC, 0, "Treasury Owner (Demo)");
  const agent = await deriveHybridIdentity(DEMO_MNEMONIC, 1, "Autonomous Bill-Pay Agent (Demo)");
  const vaultAddress = "0x5e0710e100000000000000000000000000009800" as Address;

  const intentPayload = {
    version: "qoresen-intent-v1" as const,
    intentId: "0x1111111111111111111111111111111111111111111111111111111111110042",
    chainId: DIANA_CONFIG.chainId,
    evmChainId: DIANA_CONFIG.evmChainId,
    vaultAddress,
    agentQorAddress: agent.qorAddress,
    agentEvmAddress: agent.evmAddress,
    target: DIANA_CONFIG.fUsdEvmAddress,
    selector: "0xa9059cbb" as Hex,
    valueWei: parseEther("2.5").toString(),
    nonce: 1,
    expiresAt: "2026-12-02T23:59:00.000Z",
    memo: "QoreSentinel PQ Treasury Settlement #INV-2026-042",
  };

  const envelope = signAgentIntent(intentPayload, owner);
  const offchain = verifyAgentIntentOffchain(envelope, owner.pqKey.publicKey);
  const siwq = createAndVerifySiwqSession(owner, {
    domain: "andreyjackkali.github.io",
    uri: "https://andreyjackkali.github.io/qore-sentinel/",
    nonce: "qoresendiana9800",
    statement: "Authenticate QoreSentinel autonomous agent control plane on qorechain-diana",
    issuedAt: "2026-11-26T16:00:00.000Z",
    expirationTime: "2026-12-03T00:00:00.000Z",
  });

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
    agentLabel: "treasury-agent-v1",
    permissions: ["evm"],
    expiryDays: 14,
    perTxLimitUqor: 5_000_000n,
    dailyLimitUqor: 15_000_000n,
    allowedDenoms: ["uqor", `erc20/${DIANA_CONFIG.fUsdEvmAddress.toLowerCase()}`],
    allowedEvmCalls: [`${vaultAddress.toLowerCase()}:0x2e1a7d4d`],
  });

  const client = createDianaPublicClient();
  const [telemetry, onchain] = await Promise.all([
    fetchLiveDianaTelemetry(),
    verifyAgentIntentOnchain(client, envelope),
  ]);

  // Pre-encode exact ABI calldata for live browser eth_call against 0x...0a01 (pqcVerify)
  const validPqcVerifyCalldata = encodeFunctionData({
    abi: IQORE_PQC_ABI,
    functionName: "pqcVerify",
    args: [envelope.pqPubkeyHex, envelope.pqSignatureHex, envelope.qoreSignPrefixedHex],
  });

  const tamperedSigHex = (`0x${(parseInt(envelope.pqSignatureHex.slice(2, 4), 16) ^ 0xff)
    .toString(16)
    .padStart(2, "0")}${envelope.pqSignatureHex.slice(4)}`) as Hex;

  const tamperedPqcVerifyCalldata = encodeFunctionData({
    abi: IQORE_PQC_ABI,
    functionName: "pqcVerify",
    args: [envelope.pqPubkeyHex, tamperedSigHex, envelope.qoreSignPrefixedHex],
  });

  const auditReport = scanQuantumThreatExposure({
    hasRegisteredMlDsaKey: true,
    evmWindowScoped: true,
    evmWindowHasTargetAllowlist: true,
    evmWindowBlocks: Number(windowPlan.blocks),
    hasBoundedSpendingRules: true,
    usesHybridAuthenticatedMessaging: true,
    contractEnforcesPqcVerify: true,
    ecdsaKeyExposedInHotAgent: false,
  });

  const output = {
    generatedAt: new Date().toISOString(),
    network: {
      chainId: DIANA_CONFIG.chainId,
      evmChainId: DIANA_CONFIG.evmChainId,
      evmRpcUrl: DIANA_CONFIG.evmRpcUrl,
      restUrl: DIANA_CONFIG.restUrl,
      fUsdEvmAddress: DIANA_CONFIG.fUsdEvmAddress,
      precompiles: DIANA_CONFIG.precompiles,
    },
    liveTelemetrySnapshot: telemetry,
    demoIdentities: {
      note: "Derived from public BIP-39 test vector for cryptographic verification; holds zero mainnet funds.",
      owner: {
        qorAddress: owner.qorAddress,
        evmAddress: owner.evmAddress,
        pqAlgorithm: "ML-DSA-87 (Dilithium-5 / NIST FIPS 204, algorithmId=1)",
        pqPubkeyBytes: owner.pqKey.publicKey.length,
        pqPubkeySha256: owner.pqPubkeySha256,
      },
      agent: {
        qorAddress: agent.qorAddress,
        evmAddress: agent.evmAddress,
      },
    },
    signedIntentVector: {
      payload: envelope.payload,
      payloadSha256: envelope.payloadSha256,
      signatureType: envelope.signature.signatureType,
      classicalKeyType: envelope.signature.classical.keyType,
      pqAlgorithmId: envelope.signature.pq?.algorithmId ?? 1,
      pqPubkeyBytes: (envelope.pqPubkeyHex.length - 2) / 2,
      pqSignatureBytes: (envelope.pqSignatureHex.length - 2) / 2,
      offchainVerified: offchain.valid,
      liveOnchainPqcVerify: onchain,
      validPqcVerifyCalldata,
      tamperedPqcVerifyCalldata,
    },
    siwqSessionVector: {
      domain: siwq.verifiedFields.domain,
      address: siwq.verifiedFields.address,
      chainId: siwq.verifiedFields.chainId,
      signatureType: siwq.signature.signatureType,
      verified: true,
    },
    scopedEvmWindowMessage: windowPlan.evmWindowMsg,
    abstractAccountSummary: {
      agentPubkeyHex: aaPlan.agentPubkeyHex,
      possessionProofVerified: aaPlan.possessionProofVerified,
      messageTypeUrls: aaPlan.messages.map((m) => m.typeUrl),
      enforcedRules: aaPlan.enforcedRulesSummary,
    },
    quantumAuditBaseline: auditReport,
  };

  const outPath = resolve("docs/data/live-vectors.json");
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(output, null, 2) + "\n", "utf8");
  console.log(`Wrote live ML-DSA-87 & Diana telemetry vectors to ${outPath}`);
  console.log(
    `Verified LIVE on Diana block ${telemetry.blockNumber}: pqcVerify=${onchain.valid}, tamperRejected=${onchain.tamperRejected}`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
