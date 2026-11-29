# Ergo Header Primitives — Oracle-Free PoW Derivatives & Immortal Storage-Rent Keepers

> **Two Ergo-exclusive L1 primitives built directly on `CONTEXT.headers` Proof-of-Work consensus data and Ergo's 4-year Storage Rent model on Sigma v6 (`treeVersion = 3`).**

[![CI](https://github.com/a-shannon/ergo-header-primitives/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-header-primitives/actions/workflows/ci.yml)
[![Interactive Simulator](https://img.shields.io/badge/Interactive-Simulator-0ea5e9)](https://a-shannon.github.io/ergo-header-primitives/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why Only Ergo Can Do This Natively

Unlike account-based chains that hide PoW block headers behind external oracles and never reclaim dormant state, Ergo exposes the **last 10 authenticated PoW headers directly inside smart contracts (`CONTEXT.headers`)** and enforces a **4-year Storage Rent cycle (`1,051,200` blocks)** at L1 consensus.

---

## Two Plain-Purpose Primitives

| Contract | Plain Role | ErgoTree / Worst-Case Box | Measured Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`MiningDifficultyHedge`** | **Oracle-Free Autolykos v2 Hashrate / Difficulty Derivative.** Long (miner hedging rising difficulty) and Short lock ERG collateral across `[floorDiff, capDiff]` (capped `<= 2^184 - 1` to prevent 256-bit `SBigInt` overflow). At `maturityHeight`, anyone settles directly from **`CONTEXT.headers(0).nBits`** (strictly validated unsigned 32-bit)—decoding exact 256-bit Autolykos v2 consensus difficulty on-chain with **zero external oracle**—paying exact linear payouts with `R4 == SELF.id` double-satisfaction protection, token-free confinement, and a 50/50 liveness fallback at `expiryHeight`. | **973 B** tree<br>**1,114 B** box (`<= 4,096 B`) | **723** (`0.07%` of 1M) Mid-range settlement<br>**726** (`0.07%`) Spike/Drop settlement<br>**263** (`0.03%`) Expiry 50/50 fallback |
| **`ImmortalBoxVault`** | **Decentralized Storage-Rent Keeper Bounty Marketplace.** Protects long-lived NFTs, archives, or treasuries indefinitely before 4-year storage rent triggers. Once box age reaches `refreshAge ∈ [1, 1,051,200)` (e.g. `920,000` blocks ≈ 3.5 years), any permissionless solo keeper (`INPUTS.size == 1`) refreshes the box within the application-level freshness window **`HEIGHT - 5 <= creationInfo._1 <= HEIGHT`** (rejecting EIP-39-legal stale `creationHeight == SELF.creationHeight` and future heights) and automatically claims a strictly bounded `keeperBounty` (`0.05 ERG`), without owner keys and without touching protected tokens. Supports permissionless P2PK-funded sponsor top-ups (blocking cross-contract P2S capability-NFT co-spends) and unbricked non-identity owner `proveDlog` override anytime. | **600 B** tree<br>**728 B** box (`<= 4,096 B`) | **358** (`0.04%` of 1M) Permissionless keeper refresh<br>**385** (`0.04%`) Sponsor top-up<br>**638** (`0.06%`) Owner override |

> **8-Gate Security Hardening & Reference Node Parity:** Both contracts pass `REDTEAM-LAB` AST audit with **`0 ERROR(s), 0 WARNING(s)`**, fit well within Ergo's `4,096 B` box limit, and compile cleanly to Sigma v6 (`treeVersion = 3`, `sigma-state 6.0.3`; verify live node parity via `sbt "run node-parity http://127.0.0.1:9052"`).

---

## Live Interactive Simulator

Try the **[Ergo Header Primitives Simulator](https://a-shannon.github.io/ergo-header-primitives/)**:
1. **Oracle-Free Autolykos v2 Difficulty Slider:** Drag network difficulty from `0.50 PH` to `3.00 PH`, inspect the exact compact `CONTEXT.headers(0).nBits` hex word, and see exact nanoERG payouts between Miner (Long) and Counterparty (Short).
2. **100-Year Storage-Rent Immortality Planner:** Configure initial ERG runway, keeper bounty, and sponsor top-ups, and test hostile keeper attacks (premature refresh, bounty skim, creationHeight backdating, NFT stripping).

---

## Quick Start

```bash
# Run all Sigma v6 tests and print benchmark telemetry
sbt test

# Compile both contracts and run sample Autolykos difficulty settlement math
sbt "run demo"

# Optional: Verify 2/2 byte-for-byte parity against a local Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

---

## Scope & Honest Limitations

- Reference contracts, executable Sigma v6 test suites, and an educational simulator; **not** externally audited or deployed with live mainnet funds.
- **Difficulty Retarget Dynamics:** Ergo's EIP-37 difficulty retarget runs every 1,024 blocks using an 8-epoch moving average, making `CONTEXT.headers(0).nBits` inherently smooth and resistant to single-block timestamp manipulation. For derivatives spanning multi-year maturities, counterparties should choose `[floorDiff, capDiff]` wide enough for expected hashrate regime shifts.
- **Keeper Liveness Assumption:** `ImmortalBoxVault` relies on at least one economically rational keeper noticing the `keeperBounty` within the ~6-month window `[refreshAge, 1,051,200)` (`~131,200` blocks) before storage rent triggers; setting `keeperBounty` well above transaction fees creates a strong permissionless incentive.

## License

MIT — see [LICENSE](LICENSE).
