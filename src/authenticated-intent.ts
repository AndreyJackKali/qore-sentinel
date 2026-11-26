import { createHash } from "node:crypto";
import { bytesToHex, type Address, type Hex, type PublicClient } from "viem";
import { pqcVerify as evmPqcVerify } from "@qorechain/evm";
import {
  createSiwqMessage,
  fromBase64,
  messagePqSignBytes,
  signMessage,
  signSiwq,
  verifyMessage,
  verifySiwq,
  type MessageSignature,
  type SiwqFields,
  type SiwqSignature,
} from "@qorechain/qoresign";
import { DIANA_CONFIG } from "./config.js";
import type { HybridAgentIdentity } from "./pq-identity.js";

export interface AgentIntentPayload {
  version: "qoresen-intent-v1";
  intentId: string;
  chainId: string;
  evmChainId: number;
  vaultAddress: Address;
  agentQorAddress: string;
  agentEvmAddress: Address;
  target: Address;
  selector: Hex;
  valueWei: string;
  nonce: number;
  expiresAt: string;
  memo: string;
}

export interface SignedAgentIntentEnvelope {
  payload: AgentIntentPayload;
  canonicalPayload: string;
  payloadSha256: string;
  qoreSignPrefixedHex: Hex;
  signerQorAddress: string;
  pqPubkeyHex: Hex;
  pqSignatureHex: Hex;
  signature: MessageSignature;
}

/**
 * Deterministic canonical JSON serialization with sorted keys.
 */
export function canonicalizeIntent(payload: AgentIntentPayload): string {
  const ordered = {
    agentEvmAddress: payload.agentEvmAddress.toLowerCase(),
    agentQorAddress: payload.agentQorAddress,
    chainId: payload.chainId,
    evmChainId: payload.evmChainId,
    expiresAt: payload.expiresAt,
    intentId: payload.intentId,
    memo: payload.memo,
    nonce: payload.nonce,
    selector: payload.selector.toLowerCase(),
    target: payload.target.toLowerCase(),
    valueWei: payload.valueWei,
    vaultAddress: payload.vaultAddress.toLowerCase(),
    version: payload.version,
  };
  return JSON.stringify(ordered);
}

/**
 * Sign an autonomous agent intent envelope using @qorechain/qoresign hybrid
 * secp256k1 (ADR-36) + ML-DSA-87 ("qorechain-msg-v1|qorechain-diana|<payload>").
 */
export function signAgentIntent(
  payload: AgentIntentPayload,
  signer: HybridAgentIdentity
): SignedAgentIntentEnvelope {
  const canonicalPayload = canonicalizeIntent(payload);
  const payloadSha256 = createHash("sha256").update(canonicalPayload).digest("hex");

  const signature = signMessage({
    chainId: payload.chainId,
    signer: signer.qorAddress,
    data: canonicalPayload,
    classicalKey: signer.classicalKey,
    pqKey: signer.pqKey,
  });

  if (!signature.pq) {
    throw new Error("Expected hybrid ML-DSA-87 signature layer");
  }

  const prefixedBytes = messagePqSignBytes(payload.chainId, canonicalPayload);
  const pqSigBytes = fromBase64(signature.pq.signature);

  return {
    payload,
    canonicalPayload,
    payloadSha256,
    qoreSignPrefixedHex: bytesToHex(prefixedBytes),
    signerQorAddress: signer.qorAddress,
    pqPubkeyHex: signer.pqPubkeyHex,
    pqSignatureHex: bytesToHex(pqSigBytes),
    signature,
  };
}

/**
 * Verify both classical (ADR-36 secp256k1) and post-quantum (ML-DSA-87) layers off-chain.
 */
export function verifyAgentIntentOffchain(
  envelope: SignedAgentIntentEnvelope,
  expectedPqPublicKey: Uint8Array
): { valid: boolean; error?: string } {
  try {
    verifyMessage({
      chainId: envelope.payload.chainId,
      signer: envelope.signerQorAddress,
      data: envelope.canonicalPayload,
      signature: envelope.signature,
      pqPublicKey: expectedPqPublicKey,
      requirePq: true,
    });
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Verify the ML-DSA-87 layer of a signed agent intent LIVE ON-CHAIN via QoreChain Diana's
 * native `pqcVerify` precompile (0x0000000000000000000000000000000000000a01).
 */
export async function verifyAgentIntentOnchain(
  client: PublicClient,
  envelope: SignedAgentIntentEnvelope
): Promise<{
  valid: boolean;
  tamperRejected: boolean;
  precompileAddress: Address;
}> {
  const valid = await evmPqcVerify(client, {
    pubkey: envelope.pqPubkeyHex,
    signature: envelope.pqSignatureHex,
    message: envelope.qoreSignPrefixedHex,
  });

  // Flip 1 byte in the signature and confirm on-chain precompile rejects tampering
  const sigBytes = fromBase64(envelope.signature.pq!.signature);
  const tampered = new Uint8Array(sigBytes);
  tampered[0] ^= 0xff;
  const tamperResult = await evmPqcVerify(client, {
    pubkey: envelope.pqPubkeyHex,
    signature: bytesToHex(tampered),
    message: envelope.qoreSignPrefixedHex,
  });

  return {
    valid,
    tamperRejected: !tamperResult,
    precompileAddress: DIANA_CONFIG.precompiles.pqcVerify,
  };
}

/**
 * Create, sign, and verify a Sign In With QoreChain (SIWQ) hybrid session challenge
 * for authenticating agent-to-operator control plane sessions.
 */
export function createAndVerifySiwqSession(
  signer: HybridAgentIdentity,
  opts: {
    domain: string;
    uri: string;
    nonce: string;
    statement: string;
    issuedAt?: string;
    expirationTime?: string;
  }
): {
  message: string;
  signature: SiwqSignature;
  verifiedFields: SiwqFields;
} {
  const issuedAt = opts.issuedAt ?? new Date().toISOString();
  const expirationTime =
    opts.expirationTime ?? new Date(Date.now() + 15 * 60 * 1000).toISOString();

  const message = createSiwqMessage({
    domain: opts.domain,
    address: signer.qorAddress,
    statement: opts.statement,
    uri: opts.uri,
    version: "1",
    chainId: DIANA_CONFIG.chainId,
    nonce: opts.nonce,
    issuedAt,
    expirationTime,
  });

  const signature = signSiwq({
    message,
    classicalKey: signer.classicalKey,
    pqKey: signer.pqKey,
  });

  const verifiedFields = verifySiwq({
    message,
    signature,
    domain: opts.domain,
    nonce: opts.nonce,
    chainId: DIANA_CONFIG.chainId,
    pqPublicKey: signer.pqKey.publicKey,
    requirePq: true,
  });

  return { message, signature, verifiedFields };
}
