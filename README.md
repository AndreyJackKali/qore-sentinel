# QoreSentinel

**Post-Quantum Autonomous Treasury & Agent Policy Firewall for QoreChain Diana (`chainId: 9800`)**

Built for **Build Before Q-Day: The QoreChain Developer Fest**  
- **Primary Category:** `Post-Quantum AI Agents`  
- **Special Awards:** `Best AI-Native Build` (see [`AI_USAGE.md`](./AI_USAGE.md)) · `Top-Quality Awards`  
- **Live Interactive Dashboard:** https://andreyjackkali.github.io/qore-sentinel/  
- **70-Second HD Demo Video (1280×720 MP4):** https://andreyjackkali.github.io/qore-sentinel/demo.mp4  
- **2-Minute Judge Brief:** https://andreyjackkali.github.io/qore-sentinel/judge-brief.html  
- **License:** MIT ([`LICENSE`](./LICENSE))

---

## Why QoreSentinel?

Autonomous AI agents managing on-chain treasuries face **two simultaneous existential threats**:
1. **Runaway / Compromised Agent Keys:** An unrestricted hot agent key can drain an entire treasury in one transaction.
2. **Q-Day Classical ECDSA Compromise (Harvest-Now-Decrypt-Later):** Even when an owner uses a standard smart-account, recovering the owner's `secp256k1` private key lets an attacker escalate agent caps, disable circuit breakers, or drain funds.

**QoreSentinel** solves both at the protocol + smart-contract + messaging layers using QoreChain's native post-quantum stack:

```
┌────────────────────────────────────────────────────────────────────────────┐
│                   Owner Offline ML-DSA-87 + secp256k1                      │
│   (Registers PQC key · Opens Scoped EVM Window · Sets AA Spending Rules)   │
└───────────────┬──────────────────────────────────────────┬─────────────────┘
                │ Hybrid Signed (ML-DSA-87 + ADR-36)       │ Native Lane (Cosmos)
                ▼                                          ▼
┌────────────────────────────────────┐    ┌──────────────────────────────────┐
│  @qorechain/qoresign Messaging     │    │  @qorechain/sdk + @qorechain/evm │
│  • qorechain-msg-v1|qorechain-diana│    │  • MsgOpenEVMWindow (blocks/txs/ │
│  • SIWQ hybrid session auth        │    │    uqor cap/allowedTargets)      │
│  • 2,592B pubkey / 4,627B ML-DSA   │    │  • MsgUpdateSpendingRules        │
└───────────────┬────────────────────┘    │  • MsgRegisterAuthenticator      │
                │                         └────────────────┬─────────────────┘
                ▼                                          ▼
┌────────────────────────────────────────────────────────────────────────────┐
│            QoreSentinelVault.sol (QoreChain Diana EVM · 9800)              │
│  • Per-tx cap · Rolling 24h daily cap · Tx counter · Expiry timestamp      │
│  • Target contract allowlist · Function selector allowlist · Replay guard  │
│  • High-value ML-DSA-87 co-signing via pqcVerify (0x...0a01)               │
│  • Emergency circuit breaker (unfreeze requires 0x...0a01 ML-DSA-87 proof) │
│  • PQ-verified treasury migration via pqcKeyStatus (0x...0a02)             │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## QoreChain Features & Kits Used

| Feature / Kit | Package / Precompile | Where Implemented |
| --- | --- | --- |
| **QoreChain SDK** | `@qorechain/sdk@0.14.0` | `src/config.ts`, `src/pq-identity.ts`, `src/window-and-aa.ts` |
| **QoreChain EVM Adapter** | `@qorechain/evm@0.14.0` | `src/config.ts`, `src/authenticated-intent.ts`, `src/window-and-aa.ts` |
| **QoreSign Hybrid Messaging** | `@qorechain/qoresign@0.2.0` | `src/pq-identity.ts`, `src/authenticated-intent.ts` |
| **On-Chain `pqcVerify` Precompile** | `0x0000000000000000000000000000000000000a01` | `contracts/src/QoreSentinelVault.sol`, `src/authenticated-intent.ts`, `docs/index.html` |
| **On-Chain `pqcKeyStatus` Precompile** | `0x0000000000000000000000000000000000000a02` | `contracts/src/QoreSentinelVault.sol`, `src/window-and-aa.ts` |
| **RL Consensus Precompile** | `0x0000000000000000000000000000000000000C01` | `src/window-and-aa.ts`, `contracts/src/interfaces/IQorePQC.sol` |
| **Scoped EVM Authorization Window** | `MsgOpenEVMWindow` / `MsgCloseEVMWindow` | `src/window-and-aa.ts` |
| **AbstractAccount Spending Rules** | `MsgUpdateSpendingRules` / `MsgRegisterAuthenticator` / `MsgExecuteEVM` | `src/window-and-aa.ts` |

---

## Quickstart & Verification (60 Seconds)

### Prerequisites
- Node.js 20+ (tested on Node 22)
- Foundry (`forge`)

### 1. Install Dependencies
```bash
npm install
```

### 2. Run Smart Contract Tests (Foundry)
Tests autonomous limits, rolling 24h reset, target/selector allowlists, replay protection, high-value ML-DSA-87 co-signing, **Q-Day stolen-ECDSA-key attack simulation**, circuit breaker, PQ-verified migration, and 256 fuzz runs:
```bash
npm run test:contracts
```

### 3. Run TypeScript + Live QoreChain Diana Integration Tests
Runs typecheck plus Vitest against real `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/qoresign`, AND **live `pqcVerify` (`0x...0a01`) `eth_call` on `https://evm-testnet.qore.host`**:
```bash
npm run typecheck
npm run test:live
```

### 4. Run End-to-End Live CLI Demo
```bash
npm run demo
```

### 5. Regenerate Dashboard Cryptographic Vectors
```bash
npm run generate-vectors
```

---

## Contract Compiler Settings & Testnet Details

Because `explore.qore.network` does not yet offer automated source verification, exact reproducible compiler settings are pinned in [`contracts/foundry.toml`](./contracts/foundry.toml):

- **Contract:** `contracts/src/QoreSentinelVault.sol`
- **Compiler:** `solc 0.8.28`
- **Optimizer:** `true` (`200` runs)
- **EVM Version:** `paris` (`via_ir = false`)
- **Runtime Bytecode Size:** `9,769` bytes (verified to embed both `0x0000000000000000000000000000000000000a01` and `0x0000000000000000000000000000000000000a02`)
- **Testnet Network:** `qorechain-diana` (EVM Chain ID `9800`)
- **RPC / REST:** `https://evm-testnet.qore.host` / `https://api-testnet.qore.host`
- **Dev Testnet Address (`qorechain-diana`):** `qor142crv8llmd39jl5slasct4h8hssnphtd5edwc5` (EVM: `0xAAB0361fffdb62597E90fF6185D6e7bC2130DD6d`)

To deploy `QoreSentinelVault` to `qorechain-diana` with a funded account that has registered its ML-DSA-87 key and opened a contract-creation EVM window:
```bash
cd contracts
SENTINEL_OWNER=0x... SENTINEL_GUARDIAN=0x... SENTINEL_OWNER_PQ_HASH=0x... \
  forge script script/DeployQoreSentinel.s.sol:DeployQoreSentinel \
  --rpc-url https://evm-testnet.qore.host --broadcast
```

---

## Open-Source Libraries & Credits

QoreSentinel builds directly on the following open-source libraries and official QoreChain kits:
- [`@qorechain/sdk`](https://github.com/qorechain/qorechain-sdk) (v0.14.0) — QoreChain native/EVM account derivation, ML-DSA-87 cryptography, REST/Qor clients, and AbstractAccount message composers.
- [`@qorechain/evm`](https://github.com/qorechain/qorechain-sdk) (v0.14.0) — Typed viem adapter for QoreChain precompiles (`pqcVerify`, `pqcKeyStatus`, `rlConsensusParams`) and EVM authorization windows.
- [`@qorechain/qoresign`](https://github.com/qorechain/qoresign) (v0.2.0) — Hybrid `secp256k1` + `ML-DSA-87` message signing (`qorechain-msg-v1|...`) and Sign In With QoreChain (SIWQ).
- [`viem`](https://viem.sh) — Type-safe EVM JSON-RPC client and ABI encoding.
- [`Foundry`](https://book.getfoundry.sh/) — Solidity compilation, unit testing, and property-based fuzzing.
- [`Vitest`](https://vitest.dev/) & [`TypeScript`](https://www.typescriptlang.org/) — Automated test runner and strict static type checking.
