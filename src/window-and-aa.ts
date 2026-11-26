import { bytesToHex, type Address, type Hex } from "viem";
import {
  evmWindowCost,
  evmWindowStatus,
  MAX_EVM_WINDOW_BLOCKS,
  MAX_EVM_WINDOW_TARGETS,
  MAX_EVM_WINDOW_TXS,
  openEvmWindowMessage,
  pqcKeyStatus,
  rlConsensusParams,
  weiToUqorCeil,
  type EvmWindow,
  type OpenEvmWindowMessage,
} from "@qorechain/evm";
import {
  closeEvmWindowMsg,
  executeEvmMsg,
  fetchEvmLimits,
  linkAuthenticatorMsgs,
  openEvmWindowMsg,
  revokeAuthenticatorMsg,
  signAuthenticatorLinkSecp256k1,
  validateSpendingRules,
  verifyAuthenticatorLinkProof,
  type EncodeObject,
  type PermissionSchemaResponse,
} from "@qorechain/sdk";
import { createDianaPublicClient, createDianaRestClient, DIANA_CONFIG } from "./config.js";

export interface ScopedWindowPlanInput {
  senderQor: string;
  durationMinutes: number;
  blockTimeSeconds?: number;
  maxTxs: number;
  perTxValueWei: bigint;
  perTxGasLimit: bigint;
  maxFeePerGasWei: bigint;
  allowedTargets: Address[];
  nativeOnly?: boolean;
}

export interface ScopedWindowPlan {
  blocks: bigint;
  maxTxs: bigint;
  perTxCostUqor: bigint;
  maxValueUqor: bigint;
  evmWindowMsg: OpenEvmWindowMessage;
  sdkEncodeObject: EncodeObject;
  closeWindowMsg: EncodeObject;
  warnings: string[];
}

/**
 * Compute and validate a tightly scoped QoreChain EVM authorization window
 * (transaction, value, duration/blocks, and target limits) using @qorechain/evm + @qorechain/sdk.
 */
export function buildScopedEvmWindowPlan(input: ScopedWindowPlanInput): ScopedWindowPlan {
  const warnings: string[] = [];
  const blockTime = input.blockTimeSeconds ?? 5;
  const blocks = BigInt(Math.max(1, Math.ceil((input.durationMinutes * 60) / blockTime)));
  const maxTxs = BigInt(input.maxTxs);

  if (blocks > MAX_EVM_WINDOW_BLOCKS) {
    throw new Error(`Window blocks ${blocks} exceeds chain cap ${MAX_EVM_WINDOW_BLOCKS}`);
  }
  if (maxTxs > MAX_EVM_WINDOW_TXS) {
    throw new Error(`Window maxTxs ${maxTxs} exceeds chain cap ${MAX_EVM_WINDOW_TXS}`);
  }
  if (input.allowedTargets.length > MAX_EVM_WINDOW_TARGETS) {
    throw new Error(
      `Window allowedTargets (${input.allowedTargets.length}) exceeds cap ${MAX_EVM_WINDOW_TARGETS}`
    );
  }

  // Warn and filter out read-only PQC precompiles if caller accidentally listed them
  const normalizedTargets = input.allowedTargets.filter((addr) => {
    const low = addr.toLowerCase();
    if (
      low === DIANA_CONFIG.precompiles.pqcVerify.toLowerCase() ||
      low === DIANA_CONFIG.precompiles.pqcKeyStatus.toLowerCase()
    ) {
      warnings.push(
        `Removed read-only precompile ${addr} from allowedTargets (QoreChain checks only top-level tx recipients).`
      );
      return false;
    }
    return true;
  });

  if (normalizedTargets.length === 0 && !input.nativeOnly) {
    warnings.push(
      "Empty allowedTargets permits arbitrary contract recipients; prefer scoping to QoreSentinelVault address."
    );
  }

  const perTxCostUqor = evmWindowCost({
    value: input.perTxValueWei,
    gas: input.perTxGasLimit,
    maxFeePerGas: input.maxFeePerGasWei,
  });
  const maxValueUqor = perTxCostUqor * maxTxs;
  if (maxValueUqor <= 0n) {
    throw new Error("Computed window maxValueUqor must be positive");
  }

  const params = {
    sender: input.senderQor,
    blocks,
    maxTxs,
    maxValue: maxValueUqor,
    nativeOnly: Boolean(input.nativeOnly),
    allowedTargets: normalizedTargets,
  };

  const evmWindowMsg = openEvmWindowMessage(params);
  const sdkEncodeObject = openEvmWindowMsg(params);
  const closeWindowMsg = closeEvmWindowMsg(input.senderQor);

  return {
    blocks,
    maxTxs,
    perTxCostUqor,
    maxValueUqor,
    evmWindowMsg,
    sdkEncodeObject,
    closeWindowMsg,
    warnings,
  };
}

export interface AgentSmartAccountPlanInput {
  ownerQor: string;
  agentPrivateKeyHex: Hex;
  agentLabel: string;
  permissions: string[];
  expiryDays: number;
  perTxLimitUqor: bigint;
  dailyLimitUqor: bigint;
  allowedDenoms: string[];
  allowedEvmCalls: string[];
  chainId?: string;
}

export interface AgentSmartAccountPlan {
  agentPubkeyHex: Hex;
  possessionProofVerified: boolean;
  messages: EncodeObject[];
  revokeMsg: EncodeObject;
  sampleExecuteEvmMsg: EncodeObject;
  enforcedRulesSummary: {
    permissions: string[];
    perTxLimitUqor: string;
    dailyLimitUqor: string;
    expiryUnix: number;
    allowedDenoms: string[];
    allowedEvmCalls: string[];
  };
}

/**
 * Build QoreChain AbstractAccount authenticator registration + bounded spending rules
 * (`[MsgUpdateSpendingRules, MsgRegisterAuthenticator]`), verified possession proof,
 * sample `MsgExecuteEVM`, and instant `MsgRevokeAuthenticator`.
 */
export function buildAgentSmartAccountPlan(
  input: AgentSmartAccountPlanInput
): AgentSmartAccountPlan {
  const chainId = input.chainId ?? DIANA_CONFIG.chainId;
  if (input.expiryDays < 1 || input.expiryDays > 30) {
    throw new Error("QoreChain authenticator expiry must be between 1 and 30 days");
  }
  if (input.permissions.includes("all")) {
    throw new Error("Refusing overly broad 'all' permission for autonomous agent key");
  }

  const proof = signAuthenticatorLinkSecp256k1({
    chainId,
    account: input.ownerQor,
    privateKey: input.agentPrivateKeyHex,
  });

  const possessionProofVerified = verifyAuthenticatorLinkProof({
    chainId,
    account: input.ownerQor,
    scheme: proof.scheme,
    pubkey: proof.pubkey,
    possessionProof: proof.possessionProof,
  });
  if (!possessionProofVerified) {
    throw new Error("Authenticator possession proof failed verification");
  }

  const spendingRule = {
    id: `qoresen-${input.agentLabel.toLowerCase().replace(/[^a-z0-9-]/g, "-")}`,
    enabled: true,
    perTxLimit: input.perTxLimitUqor.toString(),
    dailyLimit: input.dailyLimitUqor.toString(),
    allowedDenoms: input.allowedDenoms,
    allowedEvmCalls: input.allowedEvmCalls,
  };

  // Validate against QoreChain's exact ValidateBasic + v3.2.8 bounding rules
  validateSpendingRules([spendingRule]);

  const expiryUnix = Math.floor(Date.now() / 1000) + input.expiryDays * 86400;

  const messages = linkAuthenticatorMsgs({
    owner: input.ownerQor,
    account: input.ownerQor,
    chainId,
    scheme: proof.scheme,
    pubkey: proof.pubkey,
    permissions: input.permissions,
    expiryUnix,
    label: input.agentLabel,
    possessionProof: proof.possessionProof,
    spendingRule,
  });

  const revokeMsg = revokeAuthenticatorMsg({
    owner: input.ownerQor,
    account: input.ownerQor,
    scheme: "secp256k1",
    pubkey: proof.pubkey,
  });

  const sampleTarget = input.allowedEvmCalls[0]?.split(":")[0] ?? DIANA_CONFIG.fUsdEvmAddress;
  const sampleExecuteEvmMsg = executeEvmMsg({
    relayer: input.ownerQor,
    account: input.ownerQor,
    scheme: "secp256k1",
    pubkey: proof.pubkey,
    signature: proof.possessionProof, // structural template; runtime uses evmAuthSignBytesV2
    to: sampleTarget,
    value: "0",
    data: new Uint8Array([0x12, 0x34, 0x56, 0x78]),
    gasLimit: 250_000,
    nonce: 0,
  });

  return {
    agentPubkeyHex: bytesToHex(proof.pubkey),
    possessionProofVerified,
    messages,
    revokeMsg,
    sampleExecuteEvmMsg,
    enforcedRulesSummary: {
      permissions: input.permissions,
      perTxLimitUqor: input.perTxLimitUqor.toString(),
      dailyLimitUqor: input.dailyLimitUqor.toString(),
      expiryUnix,
      allowedDenoms: input.allowedDenoms,
      allowedEvmCalls: input.allowedEvmCalls,
    },
  };
}

export interface LiveDianaTelemetry {
  fetchedAt: string;
  chainId: string;
  evmChainId: number;
  blockNumber: string;
  activeStaticPrecompiles: string[];
  pqcParams: Record<string, unknown>;
  abstractAccountConfig: Record<string, unknown>;
  permissionSchema: PermissionSchemaResponse;
  evmLimits: {
    txMaxGas: string;
    precompileInputMaxBytes: string;
  };
  consensusParams: {
    blockTimeMs: string;
    baseGasPrice: string;
    validatorSetSize: string;
    epoch: string;
  };
}

/**
 * Query live QoreChain Diana testnet telemetry across EVM JSON-RPC + REST LCD.
 */
export async function fetchLiveDianaTelemetry(): Promise<LiveDianaTelemetry> {
  const publicClient = createDianaPublicClient();
  const rest = createDianaRestClient();

  const [
    evmChainId,
    blockNumber,
    consensus,
    evmVmParams,
    pqcParams,
    aaConfig,
    permissionSchema,
    evmLimits,
  ] = await Promise.all([
    publicClient.getChainId(),
    publicClient.getBlockNumber(),
    rlConsensusParams(publicClient),
    rest.get<{ params: { active_static_precompiles: string[] } }>("/cosmos/evm/vm/v1/params"),
    rest.get<{ params: Record<string, unknown> }>("/qorechain/pqc/v1/params"),
    rest.getAbstractAccountConfig(),
    rest.getPermissionSchema(),
    fetchEvmLimits({ rest: DIANA_CONFIG.restUrl }),
  ]);

  return {
    fetchedAt: new Date().toISOString(),
    chainId: DIANA_CONFIG.chainId,
    evmChainId,
    blockNumber: blockNumber.toString(),
    activeStaticPrecompiles: evmVmParams.params.active_static_precompiles,
    pqcParams: pqcParams.params,
    abstractAccountConfig: aaConfig.config as unknown as Record<string, unknown>,
    permissionSchema,
    evmLimits: {
      txMaxGas: evmLimits.txMaxGas.toString(),
      precompileInputMaxBytes: evmLimits.precompileInputMaxBytes.toString(),
    },
    consensusParams: {
      blockTimeMs: consensus.blockTime.toString(),
      baseGasPrice: consensus.baseGasPrice.toString(),
      validatorSetSize: consensus.validatorSetSize.toString(),
      epoch: consensus.epoch.toString(),
    },
  };
}

/**
 * Inspect an account's live on-chain PQC key status (0x...0a02) and EVM window status over REST.
 */
export async function inspectAccountLivePosture(address: Address): Promise<{
  pqcStatus: { registered: boolean; algorithmId: number; pubkeyBytes: number };
  evmWindow: EvmWindow;
}> {
  const publicClient = createDianaPublicClient();
  const [status, window] = await Promise.all([
    pqcKeyStatus(publicClient, address),
    evmWindowStatus({ rest: DIANA_CONFIG.restUrl, address }),
  ]);

  return {
    pqcStatus: {
      registered: status.registered,
      algorithmId: status.algorithmId,
      pubkeyBytes: status.pubkey === "0x" ? 0 : (status.pubkey.length - 2) / 2,
    },
    evmWindow: window,
  };
}

export { weiToUqorCeil };
