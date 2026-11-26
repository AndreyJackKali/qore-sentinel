# QoreSentinel — Submission Pack (`build.qorechain.io`)

**Event:** Build Before Q-Day: The QoreChain Developer Fest (`https://build.qorechain.io/`)  
**Submission Deadline:** `2026-12-02 23:59 UTC`  
**Primary Category:** `Post-Quantum AI Agents` ($1,500 1st / $750 2nd)  
**Special Awards:** `Best AI-Native Build` ($500 — tick AI-native checkbox, backed by `AI_USAGE.md`) · `Top-Quality Awards` ($250)  
**Payout:** Stablecoins (17–22 Dec 2026; winners asked for payout wallet & network after 16 Dec demo show)

---

## 1. Exact Links & Artifacts

- **Public GitHub Repository (MIT):** `https://github.com/AndreyJackKali/qore-sentinel`
- **Live Interactive Dashboard (GitHub Pages):** `https://andreyjackkali.github.io/qore-sentinel/`
- **2-Minute Judge Brief:** `https://andreyjackkali.github.io/qore-sentinel/judge-brief.html`
- **Cover Image (1200×675 PNG, 16:9):** `docs/cover-1200x675.png` (ready to upload directly on project form)
- **AI-Native Documentation:** `https://github.com/AndreyJackKali/qore-sentinel/blob/main/AI_USAGE.md`
- **Dev Testnet Address (`qorechain-diana`, saved privately in `secrets/qorechain_dev_wallet.json` with `chmod 600`):**
  - `qor142crv8llmd39jl5slasct4h8hssnphtd5edwc5`
  - EVM (`0x`): `0xAAB0361fffdb62597E90fF6185D6e7bC2130DD6d`
  - ML-DSA-87 pubkey keccak256: `0x832594d26d62b765c89b903243b97f5fe8f951a69d857375648325b3e4a4999c`

---

## 2. Copy-Paste Fields for `build.qorechain.io` Project Form

### Project Name
```text
QoreSentinel
```

### Short Tagline / Description
```text
Post-Quantum Autonomous Treasury & Agent Policy Firewall for QoreChain Diana (chainId 9800). Combines ML-DSA-87 on-chain precompile verification (0x...0a01 & 0x...0a02), scoped EVM authorization windows, AbstractAccount spending rules, and hybrid QoreSign authenticated messaging so autonomous AI agents stay safe even if classical ECDSA keys leak on Q-Day.
```

### How It's Made
```text
QoreSentinel enforces post-quantum safety across three coordinated layers on QoreChain Diana (EVM chainId 9800):

1. On-Chain Policy Firewall (Solidity / Foundry — contracts/src/QoreSentinelVault.sol):
   - Embeds QoreChain's native ML-DSA-87 precompiles pqcVerify (0x...0a01) and pqcKeyStatus (0x...0a02) directly in runtime bytecode (9,769 bytes).
   - Enforces per-transaction cap, rolling 24-hour daily spending cap, transaction count limit, policy expiration, target contract allowlist, function-selector allowlist, and intent replay protection.
   - High-value agent intents above the autonomous threshold require a live ML-DSA-87 co-signature over QoreSign's "qorechain-msg-v1|qorechain-diana|" domain verified via 0x...0a01.
   - Owner policy updates, circuit-breaker unfreezing, and emergency treasury migration all require ML-DSA-87 proofs (and migration verifies the destination account has a registered ML-DSA-87 key via 0x...0a02), ensuring a compromised classical ECDSA owner key drains 0 wei.

2. Native-Lane Scoping & AbstractAccount Engine (@qorechain/sdk@0.14.0 + @qorechain/evm@0.14.0):
   - Computes exact uqor window budgets via evmWindowCost() and builds validated MsgOpenEVMWindow / MsgCloseEVMWindow messages with block, tx, value, and target caps (automatically excluding read-only PQC precompiles from allowedTargets).
   - Builds verified [MsgUpdateSpendingRules, MsgRegisterAuthenticator] bundles via linkAuthenticatorMsgs() with cryptographic secp256k1 possession proofs, bounded per-tx & daily limits, and refuses overly broad "all" permissions.

3. Hybrid Authenticated Messaging & Live Browser Verifier (@qorechain/qoresign@0.2.0):
   - Signs canonical agent intent envelopes and SIWQ control-plane sessions with hybrid secp256k1 (ADR-36) + ML-DSA-87 (2,592-byte pubkey, 4,627-byte signature).
   - Includes a zero-dependency live web dashboard that executes real eth_call requests directly against https://evm-testnet.qore.host precompile 0x...0a01 to verify valid signatures and reject 1-bit tampered signatures in real time, alongside an interactive Q-Day Firewall Simulator and Quantum Threat Exposure Scanner.

Verified with 15/15 Foundry tests (including 256 fuzz runs and Q-Day attack simulation), 9/9 Vitest tests (including live Diana 0x...0a01 verification), and automated headless Chromium audits.
```

### Category & Special Awards to Tick
- **Category:** `Post-Quantum AI Agents`
- **AI-Native Option (`Best AI-Native Build`):** **YES** (backed by `AI_USAGE.md`)
- **Kits / Features Used (tick only what is genuinely in the repo):**
  - `@qorechain/sdk` (TypeScript)
  - `@qorechain/evm`
  - `@qorechain/qoresign`
  - `pqcVerify` (`0x...0a01`) & `pqcKeyStatus` (`0x...0a02`) precompiles
  - Scoped EVM Window (`MsgOpenEVMWindow`)
  - AbstractAccount / Spending Rules (`MsgUpdateSpendingRules`, `MsgRegisterAuthenticator`, `MsgExecuteEVM`)

---

## 3. Owner Action Items Required Before `2026-12-02 23:59 UTC`

Because `build.qorechain.io` and `dashboard.qorechain.io/faucet` require interactive GitHub/X/QoreX login (which this agent strictly does not bypass), the owner should complete these quick steps (~10 minutes):

1. **Register on `https://build.qorechain.io/register`:**
   - Sign in with GitHub (`AndreyJackKali`), connect X account, and connect QoreX wallet on **Testnet (`qorechain-diana`)**.
2. **Claim Free Test QOR from Faucet (`https://dashboard.qorechain.io/faucet`):**
   - Sign in on Dashboard -> Faucet (redirects to `/auth/signin`), paste your QoreX `qor1...` address (and optionally our dev address `qor142crv8llmd39jl5slasct4h8hssnphtd5edwc5` if you want to deploy `QoreSentinelVault` from the VPS).
3. *(Optional, High-Impact for On-Chain Score)* **Deploy `QoreSentinelVault.sol` Live on Diana Testnet:**
   - Once `qor142crv8llmd39jl5slasct4h8hssnphtd5edwc5` (or your QoreX address) has ~1 test QOR, register its ML-DSA-87 key, open a contract-creation EVM window, and run:
     ```bash
     cd contracts
     SENTINEL_OWNER=0xAAB0361fffdb62597E90fF6185D6e7bC2130DD6d \
     SENTINEL_GUARDIAN=0xAAB0361fffdb62597E90fF6185D6e7bC2130DD6d \
     SENTINEL_OWNER_PQ_HASH=0x832594d26d62b765c89b903243b97f5fe8f951a69d857375648325b3e4a4999c \
     forge script script/DeployQoreSentinel.s.sol:DeployQoreSentinel \
       --rpc-url https://evm-testnet.qore.host --broadcast
     ```
   - Add the deployed contract address & tx hash to your project page + `README.md` (Ship Weeks automatically scans runtime bytecode for `0x...0a01` & `0x...0a02` and marks "First contract with a PQC check"!).
4. **Record a <= 3-Minute Demo Video (Required by Rules):**
   - **0:00–0:30:** Open `https://andreyjackkali.github.io/qore-sentinel/` — show live Diana block height (`chainId 9800`) and click **"Verify ML-DSA-87 Live on Diana 0x0a01"** (shows real valid=true + 1-bit tamper=false).
   - **0:30–1:15:** Show **Q-Day Drill & Policy Firewall Simulator** — trigger `Normal Invoice (1.5 QOR)` (approved), `High Value (3.5 QOR)` (requires ML-DSA-87), and `Q-Day ECDSA Leak Attack` (BLOCKED by `0x...0a01`).
   - **1:15–2:00:** Show `MsgOpenEVMWindow` and `AbstractAccount` `[MsgUpdateSpendingRules, MsgRegisterAuthenticator]` payloads + live Diana Account Quantum Scanner.
   - **2:00–2:45:** Run `npm run demo` and `npm run test:contracts` in terminal showing 15/15 Forge tests (incl. 256 fuzz runs) + live `0x...0a01` precompile verification.
5. **Create Project on `build.qorechain.io`, Install QoreChain Build GitHub App, Upload `docs/cover-1200x675.png`, Link Repo + Video + `qor1...` Address, and Tick `AI-Native`!**
