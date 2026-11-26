# AI_USAGE.md — AI-Native Engineering Record (Best AI-Native Build)

This document transparently records how AI agents and human direction collaborated to design, implement, debug, and verify **QoreSentinel** during **Build Before Q-Day: The QoreChain Developer Fest** (November 2026).

---

## 1. Workflow Overview

QoreSentinel was built using an **evidence-driven AI-native workflow** where every specification, ABI, precompile address, and security invariant was verified directly against QoreChain's live Diana testnet (`qorechain-diana`, EVM chain ID `9800`) and published TypeScript definitions (`@qorechain/sdk@0.14.0`, `@qorechain/evm@0.14.0`, `@qorechain/qoresign@0.2.0`) rather than relying on assumptions.

### Five-Stage Pipeline
1. **Live Protocol & SDK Introspection:** Queried `https://api-testnet.qore.host/cosmos/evm/vm/v1/params`, `/qorechain/pqc/v1/params`, `/qorechain/abstractaccount/v1/permission_schema`, and `/qorechain/pqc/v1/evm_limits` alongside npm `.d.ts` declarations to confirm exact precompile addresses (`0x...0a01`, `0x...0a02`, `0x...0C01`), ML-DSA-87 sizes (`2,592B` pubkey, `4,627B` signature), and AbstractAccount v3.2.8 spending-rule bounds.
2. **Adversarial Contract Architecture & Foundry Verification:** Designed `QoreSentinelVault.sol` directly around the Q-Day Drill threat model (compromised classical `secp256k1` owner key), wrote 15 targeted unit + attack + fuzz tests (`256` fuzz runs), and verified runtime bytecode contains literal precompile references (`0x...0a01` and `0x...0a02`).
3. **Real-SDK TypeScript Engine:** Implemented hybrid identity derivation, QoreSign domain-separated authenticated messaging (`"qorechain-msg-v1|qorechain-diana|..."`), SIWQ session verification, scoped EVM window sizing (`evmWindowCost` + `weiToUqorCeil`), AbstractAccount authenticator possession-proof linking, and the Quantum Threat Exposure Scanner.
4. **Live On-Chain Precompile Proof Loop:** Executed real `eth_call` invocations against live Diana precompile `0x...0a01` confirming both acceptance of a real `4,627`-byte ML-DSA-87 signature and rejection of a 1-bit flipped signature, then persisted pre-encoded calldata vectors for one-click browser verification.
5. **Automated Browser & CI Verification:** Audited both `docs/index.html` and `docs/judge-brief.html` in headless Chromium (`0` console errors, `0` page errors, `0` horizontal overflow on desktop and mobile viewports) and wired GitHub Actions CI + GitHub Pages deployment.

---

## 2. Concrete Bugs Caught & Resolved Iteratively During AI-Native Development

Rather than shipping untested generated code, our build loop ran compilers, Foundry, Vitest, and live Diana RPC checks at every step and fixed real protocol mismatches immediately:

| Defect Caught | Tool / Check That Caught It | Root Cause & Exact Fix Applied |
| --- | --- | --- |
| **Solidity EIP-55 checksum error on `0x...0c01`** | `forge test` (`Solc 0.8.28`) | Solc accepted lowercase `0x...0a01` and `0x...0a02` but required checksummed `0x0000000000000000000000000000000000000C01` for `RL_CONSENSUS`. Updated `IQorePQC.sol`. |
| **Solidity stack-too-deep in `computePolicyDigest`** | `forge test` (`Solc 0.8.28`) | Encoding 15 parameters in a single `abi.encode` frame exceeded EVM stack depth without `via_ir`. Refactored into structured `boundsHash` + `allowlistHash` sub-digests to keep fast non-IR compilation (`via_ir = false`). |
| **`ClassicalKeyType` mismatch (`"eth"` vs `"eth_secp256k1"`)** | `tsc --noEmit` & `vitest` | `@qorechain/qoresign@0.2.0` indexes `CLASSICAL_PATHS` by `"eth_secp256k1"` (not `"eth"`). Inspected `message-*.d.ts` and updated `src/pq-identity.ts`. |
| **SIWQ nonce validation failure (`SIWQ_MALFORMED`)** | `vitest` (`@qorechain/qoresign`) | QoreSign enforces strictly alphanumeric SIWQ nonces (`>= 8` chars, no hyphens). Updated nonces in `src/cli.ts`, `src/generate-vectors.ts`, and `tests/qoresen.test.ts`. |
| **Viem minor `Chain` type incompatibility with `@qorechain/evm`** | `tsc --noEmit` | Pinned clean structural `Chain` bridge in `src/config.ts` while preserving full `qorechainTestnet` runtime metadata (`id: 9800`). |
| **Read-only precompile accidentally listed in `allowedTargets`** | Domain invariant check from QoreChain FAQ | Added automatic filter + warning in `buildScopedEvmWindowPlan()` so `0x...0a01` and `0x...0a02` are never wasted as `allowedTargets` slots. |

---

## 3. Division of Work: AI Contributions vs. Human Contributions

### AI-Assisted Work (Generated & Verified in Loop)
- Automated inspection of QoreChain Diana REST/EVM endpoints and `@qorechain/*` TypeScript definitions.
- Initial drafting and iterative refinement of `contracts/src/QoreSentinelVault.sol`, `contracts/test/QoreSentinelVault.t.sol`, `src/*.ts`, `tests/qoresen.test.ts`, `docs/index.html`, `docs/judge-brief.html`, and GitHub Actions workflows.
- Generation of cryptographic verification vectors (`docs/data/live-vectors.json`) tested live against Diana block `10,797,725+`.
- Automated headless Chromium DOM/console/overflow audit and cover image rendering (`docs/cover-1200x675.png`).

### Human Direction & Ownership
- Product strategy, hackathon track selection (`Post-Quantum AI Agents` + `Best AI-Native Build`), threat-model prioritization (Q-Day ECDSA compromise + autonomous treasury policy firewall), and strict security/operational guardrails (zero secrets in repo, honest LIVE vs. SIMULATION UI labeling, no CAPTCHA/auth bypass).
- Account registration on `build.qorechain.io`, QoreX wallet connection, testnet faucet claim (`dashboard.qorechain.io/faucet`), final demo video recording, and submission review.

---

## 4. Verification Summary

- **Foundry (`contracts/`):** `15 / 15` tests passing (including `256` fuzz runs on `testFuzz_NeverExceedsPerTxCap`), runtime bytecode verified to include `0x...0a01` & `0x...0a02`.
- **TypeScript (`tsc --noEmit`):** `0` errors.
- **Vitest (`QORE_LIVE_TESTS=1 npm test`):** `9 / 9` tests passing, including live on-chain ML-DSA-87 verification on `https://evm-testnet.qore.host` (`0x...0a01`).
- **Headless Chromium UI Audit:** `0` console errors, `0` uncaught page errors, `0` horizontal overflow on desktop (`1280×800`) and mobile (`390×844`) for both `docs/index.html` and `docs/judge-brief.html`.
