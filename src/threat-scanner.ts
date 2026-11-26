import type { Address, Hex } from "viem";

export interface QuantumPostureInput {
  hasRegisteredMlDsaKey: boolean;
  evmWindowScoped: boolean;
  evmWindowHasTargetAllowlist: boolean;
  evmWindowBlocks: number;
  hasBoundedSpendingRules: boolean;
  usesHybridAuthenticatedMessaging: boolean;
  contractEnforcesPqcVerify: boolean;
  ecdsaKeyExposedInHotAgent: boolean;
}

export interface ThreatFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "ok";
  title: string;
  detail: string;
  remediation: string;
}

export interface QuantumAuditReport {
  score: number;
  grade: "Q-DAY READY" | "GUARDED" | "EXPOSED" | "CRITICAL";
  hndlExposureLevel: "MINIMAL" | "MODERATE" | "SEVERE";
  findings: ThreatFinding[];
}

/**
 * Quantum Threat Exposure Scanner: scores an autonomous AI agent deployment
 * across 6 QoreChain post-quantum security dimensions (0-100).
 */
export function scanQuantumThreatExposure(input: QuantumPostureInput): QuantumAuditReport {
  let score = 0;
  const findings: ThreatFinding[] = [];

  if (input.hasRegisteredMlDsaKey) {
    score += 20;
    findings.push({
      id: "PQC-01",
      severity: "ok",
      title: "ML-DSA-87 Identity Registered (NIST FIPS 204)",
      detail: "Account anchors hybrid signing with Dilithium-5 / ML-DSA-87 (algorithmId = 1).",
      remediation: "Keep ML-DSA-87 secret key offline; rotate via MsgRotatePQCKey if compromised.",
    });
  } else {
    findings.push({
      id: "PQC-01",
      severity: "critical",
      title: "Missing ML-DSA-87 Registration",
      detail: "Classical-only secp256k1 identity is vulnerable to Shor's algorithm & HNDL.",
      remediation: "Submit MsgRegisterPQCKeyV2 with algorithmId=1 before funding or deploying.",
    });
  }

  if (input.evmWindowScoped && input.evmWindowHasTargetAllowlist && input.evmWindowBlocks <= 720) {
    score += 20;
    findings.push({
      id: "WIN-02",
      severity: "ok",
      title: "Tightly Scoped EVM Authorization Window",
      detail: `Window capped at ${input.evmWindowBlocks} blocks with explicit allowedTargets.`,
      remediation: "Close immediately via MsgCloseEVMWindow when agent session ends.",
    });
  } else if (input.evmWindowScoped) {
    score += 10;
    findings.push({
      id: "WIN-02",
      severity: "medium",
      title: "Broad EVM Authorization Window",
      detail: "Window lacks target allowlist or exceeds 1-hour (720-block) budget.",
      remediation: "Pass allowedTargets: [vaultAddress] and blocks <= 720 to openEvmWindowMsg.",
    });
  } else {
    findings.push({
      id: "WIN-02",
      severity: "high",
      title: "Unscoped or Missing EVM Window Policy",
      detail: "Without explicit tx/value/block/target limits, compromised EVM keys have wide blast radius.",
      remediation: "Use buildScopedEvmWindowPlan() to compute exact uqor cost and target caps.",
    });
  }

  if (input.hasBoundedSpendingRules) {
    score += 20;
    findings.push({
      id: "AA-03",
      severity: "ok",
      title: "AbstractAccount Spending Rules Enforced",
      detail: "Per-tx and 24h daily limits bound delegated agent keys on-chain.",
      remediation: "Re-link agent authenticators at least every 30 days; never grant 'all' permission.",
    });
  } else {
    findings.push({
      id: "AA-03",
      severity: "critical",
      title: "Unbounded Agent Spending",
      detail: "Agent key lacks on-chain AbstractAccount per-tx and daily limits.",
      remediation: "Send [MsgUpdateSpendingRules, MsgRegisterAuthenticator] via linkAuthenticatorMsgs.",
    });
  }

  if (input.usesHybridAuthenticatedMessaging) {
    score += 15;
    findings.push({
      id: "MSG-04",
      severity: "ok",
      title: "Hybrid QoreSign Authenticated Messaging Active",
      detail: "Intents carry ADR-36 secp256k1 + ML-DSA-87 ('qorechain-msg-v1|qorechain-diana|') proofs.",
      remediation: "Enforce nonce monotonicity and short expiry windows on every intent envelope.",
    });
  } else {
    findings.push({
      id: "MSG-04",
      severity: "high",
      title: "Unauthenticated or Classical-Only Intent Messaging",
      detail: "Off-chain instructions without ML-DSA-87 signatures can be forged post-Q-Day.",
      remediation: "Sign all intents with @qorechain/qoresign signMessage() and verify on-chain.",
    });
  }

  if (input.contractEnforcesPqcVerify) {
    score += 15;
    findings.push({
      id: "EVM-05",
      severity: "ok",
      title: "On-Chain pqcVerify (0x...0a01) Contract Firewall",
      detail: "QoreSentinelVault enforces live precompile verification for policy updates & high-value spends.",
      remediation: "Keep enforceOnChainKeyStatus=true so migrations also verify 0x...0a02.",
    });
  } else {
    findings.push({
      id: "EVM-05",
      severity: "high",
      title: "No On-Chain Precompile Enforcement",
      detail: "Smart contract relies solely on msg.sender (ECDSA) without calling 0x...0a01.",
      remediation: "Integrate IQorePQC(0x...0a01).pqcVerify in sensitive treasury entrypoints.",
    });
  }

  if (!input.ecdsaKeyExposedInHotAgent) {
    score += 10;
    findings.push({
      id: "QDAY-06",
      severity: "ok",
      title: "Owner Keys Isolated From Hot Agent Runtime",
      detail: "Owner ML-DSA-87 key stays offline while scoped agent key operates inside limits.",
      remediation: "Maintain guardian watchtower able to call triggerCircuitBreaker() on anomalies.",
    });
  } else {
    findings.push({
      id: "QDAY-06",
      severity: "critical",
      title: "Owner Classical Key Present in Agent Runtime",
      detail: "Hot-runtime compromise leaks owner key (fails Q-Day Drill).",
      remediation: "Remove owner key from agent runtime; delegate via AbstractAccount + QoreSentinelVault.",
    });
  }

  const grade: QuantumAuditReport["grade"] =
    score >= 90 ? "Q-DAY READY" : score >= 70 ? "GUARDED" : score >= 45 ? "EXPOSED" : "CRITICAL";
  const hndlExposureLevel: QuantumAuditReport["hndlExposureLevel"] =
    score >= 85 ? "MINIMAL" : score >= 55 ? "MODERATE" : "SEVERE";

  return { score, grade, hndlExposureLevel, findings };
}

export interface FirewallPolicyConfig {
  frozen: boolean;
  perTxCapQor: number;
  dailyCapQor: number;
  dailySpentQor: number;
  txLimit: number;
  txUsed: number;
  pqCosignThresholdQor: number;
  allowedTargets: Address[];
  allowedSelectors: Hex[];
}

export interface SimulatedIntentRequest {
  actionType: "agent_intent" | "policy_escalation" | "unfreeze" | "treasury_migration";
  amountQor: number;
  target: Address;
  selector: Hex;
  hasValidMlDsaSignature: boolean;
  ecdsaCompromisedAttack: boolean;
  recipientHasPqKey?: boolean;
}

export interface FirewallDecision {
  allowed: boolean;
  layer: "CIRCUIT_BREAKER" | "POLICY_BOUNDS" | "ALLOWLIST" | "PQC_PRECOMPILE_0A01" | "PQC_KEY_STATUS_0A02" | "APPROVED";
  reason: string;
  pqCosigned: boolean;
}

/**
 * Deterministic mirror of QoreSentinelVault's on-chain policy firewall for pre-flight
 * simulation before broadcasting an agent transaction.
 */
export function evaluateFirewallIntent(
  policy: FirewallPolicyConfig,
  req: SimulatedIntentRequest
): FirewallDecision {
  if (req.actionType === "policy_escalation") {
    if (!req.hasValidMlDsaSignature) {
      return {
        allowed: false,
        layer: "PQC_PRECOMPILE_0A01",
        reason: req.ecdsaCompromisedAttack
          ? "Q-Day Attack Blocked: stolen ECDSA owner key failed IQorePQC(0x...0a01).pqcVerify()."
          : "Policy update requires valid owner ML-DSA-87 signature verified via 0x...0a01.",
        pqCosigned: false,
      };
    }
    return {
      allowed: true,
      layer: "APPROVED",
      reason: "Policy update authorized by valid ML-DSA-87 signature (0x...0a01).",
      pqCosigned: true,
    };
  }

  if (req.actionType === "unfreeze") {
    if (!req.hasValidMlDsaSignature) {
      return {
        allowed: false,
        layer: "PQC_PRECOMPILE_0A01",
        reason: "Circuit breaker unfreeze blocked: valid ML-DSA-87 owner proof required.",
        pqCosigned: false,
      };
    }
    return {
      allowed: true,
      layer: "APPROVED",
      reason: "Circuit breaker unfrozen with verified ML-DSA-87 proof.",
      pqCosigned: true,
    };
  }

  if (req.actionType === "treasury_migration") {
    if (!req.recipientHasPqKey) {
      return {
        allowed: false,
        layer: "PQC_KEY_STATUS_0A02",
        reason: "Migration blocked: recipient has no ML-DSA-87 key on pqcKeyStatus (0x...0a02).",
        pqCosigned: false,
      };
    }
    if (!req.hasValidMlDsaSignature) {
      return {
        allowed: false,
        layer: "PQC_PRECOMPILE_0A01",
        reason: "Migration blocked: invalid owner ML-DSA-87 proof on pqcVerify (0x...0a01).",
        pqCosigned: false,
      };
    }
    return {
      allowed: true,
      layer: "APPROVED",
      reason: "Emergency treasury migration verified on 0x...0a01 and 0x...0a02.",
      pqCosigned: true,
    };
  }

  // Standard autonomous agent intent
  if (policy.frozen) {
    return {
      allowed: false,
      layer: "CIRCUIT_BREAKER",
      reason: "VaultFrozen: circuit breaker active — all autonomous spending halted.",
      pqCosigned: false,
    };
  }
  if (policy.txUsed >= policy.txLimit) {
    return {
      allowed: false,
      layer: "POLICY_BOUNDS",
      reason: `TxLimitExceeded: ${policy.txUsed}/${policy.txLimit} scoped transactions already consumed.`,
      pqCosigned: false,
    };
  }
  const targetOk = policy.allowedTargets.some(
    (t) => t.toLowerCase() === req.target.toLowerCase()
  );
  if (!targetOk) {
    return {
      allowed: false,
      layer: "ALLOWLIST",
      reason: `TargetNotAllowed: ${req.target} is not in agent's scoped target allowlist.`,
      pqCosigned: false,
    };
  }
  const selectorOk = policy.allowedSelectors.some(
    (s) => s.toLowerCase() === req.selector.toLowerCase()
  );
  if (!selectorOk) {
    return {
      allowed: false,
      layer: "ALLOWLIST",
      reason: `SelectorNotAllowed: ${req.selector} is blocked by function-selector firewall.`,
      pqCosigned: false,
    };
  }
  if (req.amountQor > policy.perTxCapQor) {
    return {
      allowed: false,
      layer: "POLICY_BOUNDS",
      reason: `PerTxCapExceeded: ${req.amountQor} QOR > per-tx cap ${policy.perTxCapQor} QOR.`,
      pqCosigned: false,
    };
  }
  if (policy.dailySpentQor + req.amountQor > policy.dailyCapQor) {
    return {
      allowed: false,
      layer: "POLICY_BOUNDS",
      reason: `DailyCapExceeded: projected ${policy.dailySpentQor + req.amountQor} QOR > 24h cap ${policy.dailyCapQor} QOR.`,
      pqCosigned: false,
    };
  }
  if (req.amountQor > policy.pqCosignThresholdQor) {
    if (!req.hasValidMlDsaSignature) {
      return {
        allowed: false,
        layer: "PQC_PRECOMPILE_0A01",
        reason: `High-value intent (${req.amountQor} QOR > ${policy.pqCosignThresholdQor} QOR threshold) requires ML-DSA-87 co-signature verified at 0x...0a01.`,
        pqCosigned: false,
      };
    }
    return {
      allowed: true,
      layer: "APPROVED",
      reason: `High-value intent (${req.amountQor} QOR) approved with live ML-DSA-87 co-signature (0x...0a01).`,
      pqCosigned: true,
    };
  }

  return {
    allowed: true,
    layer: "APPROVED",
    reason: `Autonomous intent (${req.amountQor} QOR) approved within scoped policy bounds.`,
    pqCosigned: false,
  };
}
