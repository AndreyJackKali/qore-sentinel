import { createHash } from "node:crypto";
import { bytesToHex, type Address, type Hex } from "viem";
import { toEvmAddress, toQorAddress } from "@qorechain/evm/window";
import {
  deriveUnifiedAccount,
  generatePqcKeypair,
  pqcSign,
  pqcVerify as sdkPqcVerify,
  qoreAddresses,
} from "@qorechain/sdk";
import {
  deriveCanonicalPqKey,
  deriveClassicalKey,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  type ClassicalKey,
  type PqKeyPair,
} from "@qorechain/qoresign";

export interface HybridAgentIdentity {
  label: string;
  qorAddress: string;
  evmAddress: Address;
  svmAddress: string;
  classicalKey: ClassicalKey;
  pqKey: PqKeyPair;
  pqPubkeyHex: Hex;
  pqPubkeySha256: string;
}

/**
 * Derive a full unified QoreChain identity (qor1 + 0x + SVM + secp256k1 + canonical ML-DSA-87)
 * from a BIP-39 mnemonic using @qorechain/sdk and @qorechain/qoresign.
 */
export async function deriveHybridIdentity(
  mnemonic: string,
  index: number = 0,
  label: string = "QoreSentinel Owner"
): Promise<HybridAgentIdentity> {
  const unified = await deriveUnifiedAccount(mnemonic, index);
  const classicalKey = deriveClassicalKey({ mnemonic, type: "eth_secp256k1", index });
  const pqKey = deriveCanonicalPqKey({ mnemonic, address: unified.cosmos });

  // Sanity-check cross-package address equivalence (SDK <-> EVM <-> QoreSign)
  const evmFromQor = toEvmAddress(unified.cosmos);
  const qorFromEvm = toQorAddress(unified.evm);
  if (evmFromQor.toLowerCase() !== unified.evm.toLowerCase()) {
    throw new Error(`Address conversion mismatch: ${evmFromQor} vs ${unified.evm}`);
  }
  if (qorFromEvm !== unified.cosmos) {
    throw new Error(`Bech32 conversion mismatch: ${qorFromEvm} vs ${unified.cosmos}`);
  }

  const pqPubkeyHex = bytesToHex(pqKey.publicKey);
  const pqPubkeySha256 = createHash("sha256").update(pqKey.publicKey).digest("hex");

  return {
    label,
    qorAddress: unified.cosmos,
    evmAddress: unified.evm as Address,
    svmAddress: unified.svm,
    classicalKey,
    pqKey,
    pqPubkeyHex,
    pqPubkeySha256,
  };
}

/**
 * Resolve unified QoreChain address forms from either a `qor1...` or `0x...` address.
 */
export function resolveUnifiedAddress(address: string): {
  cosmos: string;
  evm: Address;
  svm: string;
} {
  const trimmed = address.trim();
  const resolved = trimmed.startsWith("0x")
    ? qoreAddresses({ evm: trimmed })
    : qoreAddresses({ cosmos: trimmed });
  return {
    cosmos: resolved.cosmos,
    evm: resolved.evm as Address,
    svm: resolved.svm,
  };
}

/**
 * Generate a standalone ephemeral ML-DSA-87 keypair via @qorechain/sdk
 * and perform a self-test sign/verify cycle.
 */
export function createVerifiedMlDsaKeypair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyBytes: number;
  expectedSignatureBytes: number;
  selfTestPassed: boolean;
} {
  const kp = generatePqcKeypair();
  const probe = new TextEncoder().encode("qoresen-self-test-v1");
  const sig = pqcSign(kp.secretKey, probe);
  const selfTestPassed = sdkPqcVerify(kp.publicKey, probe, sig);
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyBytes: kp.publicKey.length,
    expectedSignatureBytes: ML_DSA_87_SIGNATURE_LENGTH,
    selfTestPassed: selfTestPassed && kp.publicKey.length === ML_DSA_87_PUBLIC_KEY_LENGTH,
  };
}
