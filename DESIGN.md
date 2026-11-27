# Consensus Math & Security Design — `ergo-header-primitives`

## 1. Exact On-Chain Autolykos v2 `nBits` Decoding (`MiningDifficultyHedge`)

Unlike Bitcoin (where `nBits` encodes the PoW *target* so smaller = harder), Ergo's `Header.nBits` directly encodes **`requiredDifficulty: BigInt`** (larger = higher network hashrate) using `RequiredDifficulty.encodeCompactBits`:
```text
nBits (unsigned 32-bit in Long): [exp (1B) | m2 (1B) | m1 (1B) | m0 (1B)]
requiredDifficulty = ((m2 << 16) | (m1 << 8) | m0) * 256^(exp - 3)
```
Inside `MiningDifficultyHedgeScript`:
1. `longToByteArray(CONTEXT.headers(0).nBits)` extracts `[exp, m2, m1, m0]` at bytes `4..7`.
2. Validates `exp ∈ [3, 32]`, `m2 < 128` (non-negative sign bit), and non-zero mantissa.
3. Places `(m2, m1, m0)` at big-endian offsets `(32 - exp, 33 - exp, 34 - exp)` inside a 32-byte array and converts via `byteArrayToBigInt(diffBE)`.
4. Clamps `obsDiff` to `[floorDiff, capDiff]` and computes the exact linear split with `minBoxErg` dust preservation:
   ```scala
   val distBig   = (SELF.value - 2L * minBoxErg).toBigInt
   val longExtra = ((distBig * (clamped - floorDiff)) / (capDiff - floorDiff)).toLong
   val longPay   = minBoxErg + longExtra
   val shortPay  = SELF.value - longPay
   ```
5. **Double-Satisfaction Prevention:** Both payout boxes (`OUTPUTS(0)` for Long, `OUTPUTS(1)` for Short) must carry `R4[Coll[Byte]] == SELF.id`, so two hedges with identical counterparties can never share one payout box.

---

## 2. Storage-Rent Invariants (`ImmortalBoxVault`, `266 B` ErgoTree)

Ergo's consensus storage rent allows miners to charge rent on any box whose age reaches `HEIGHT - creationInfo._1 >= 1,051,200` (~4 years at 2-minute blocks).

`ImmortalBoxVaultScript` enforces five airtight invariants on every permissionless keeper refresh:
1. **Strict Age Gate:** `HEIGHT >= SELF.creationInfo._1 + refreshAge` (default `920,000` blocks ≈ 3.5 years). Keepers cannot spam refreshes early to siphon bounties.
2. **EIP-39 Anti-Backdating:** `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5`. Keepers cannot backdate the refreshed box's creation height to leave it exposed to immediate miner rent sweeps.
3. **Bounded Bounty & Reserve Floor:** `OUTPUTS(0).value >= SELF.value - keeperBounty` and `OUTPUTS(0).value >= minReserveErg`.
4. **Immutable Asset & Parameter Lineage:** `propositionBytes`, `tokens`, `R4`, and `R5` must match `SELF` identically.
5. **Single-Vault Transaction Guard:** `INPUTS.filter(b => b.propositionBytes == SELF.propositionBytes).size == 1` prevents cross-vault double-satisfaction.
