# Consensus Math & Security Design — `ergo-header-primitives`

## 1. Exact On-Chain Autolykos v2 `nBits` Decoding (`MiningDifficultyHedge`)

Unlike Bitcoin (where `nBits` encodes the PoW *target* so smaller = harder), Ergo's `Header.nBits` directly encodes **`requiredDifficulty: BigInt`** (larger = higher network hashrate) using `RequiredDifficulty.encodeCompactBits`:
```text
nBits (unsigned 32-bit in Long): [exp (1B) | m2 (1B) | m1 (1B) | m0 (1B)]
requiredDifficulty = ((m2 << 16) | (m1 << 8) | m0) * 256^(exp - 3)
```
Inside `MiningDifficultyHedgeScript` (`973 B` ErgoTree, `1,114 B` worst-case `ErgoBox <= 4,096 B`):
1. Validates `SELF.tokens.size == 0`, `0 < maturityH < expiryH <= Int.MaxValue`, `0 < floorDiff < capDiff <= 2^184 - 1` (preventing 256-bit signed `SBigInt` overflow on `distBig * (clamped - floorDiff)`), and strict 32-bit unsigned `0 <= CONTEXT.headers(0).nBits <= 0xffffffffL`.
2. `longToByteArray(CONTEXT.headers(0).nBits)` extracts `[exp, m2, m1, m0]` at bytes `4..7`.
3. Validates `exp ∈ [3, 32]`, `m2 < 128` (non-negative sign bit), and non-zero mantissa.
4. Places `(m2, m1, m0)` at big-endian offsets `(32 - exp, 33 - exp, 34 - exp)` inside a 32-byte array and converts via `byteArrayToBigInt(diffBE)`.
5. Clamps `obsDiff` to `[floorDiff, capDiff]` and computes the exact linear split with `minBoxErg` dust preservation:
   ```scala
   val distBig   = (SELF.value - 2L * minBoxErg).toBigInt
   val longExtra = ((distBig * (clamped - floorDiff)) / (capDiff - floorDiff)).toLong
   val longPay   = minBoxErg + longExtra
   val shortPay  = SELF.value - longPay
   ```
6. **Double-Satisfaction Prevention:** Both payout boxes (`OUTPUTS(0)` for Long, `OUTPUTS(1)` for Short) must carry `R4[Coll[Byte]] == SELF.id`, so two hedges with identical counterparties can never share one payout box.

---

## 2. Storage-Rent Invariants (`ImmortalBoxVault`, `600 B` ErgoTree, `728 B` worst-case `ErgoBox <= 4,096 B`)

Ergo's consensus storage rent allows miners to charge rent on any box whose age reaches `HEIGHT - creationInfo._1 >= 1,051,200` (~4 years at 2-minute blocks).

> **Important Distinction — EIP-39 vs. Application-Level Freshness:** Ergo 5.0+/6.x **EIP-39 (`txMonotonicHeight`)** only enforces `output.creationHeight >= max(input.creationHeight)` and `<= currentBlockHeight`. Under EIP-39 alone, a malicious keeper could legally refresh the vault with a *stale* `OUTPUTS(0).creationInfo._1 == SELF.creationInfo._1`, collecting the bounty without resetting the 4-year storage-rent clock! Therefore `ImmortalBoxVault` enforces an explicit **application-level creation-height freshness window**.

`ImmortalBoxVaultScript` enforces seven airtight invariants across its permissionless and owner branches:
1. **Strict Age & Two-Sided Parameter Bounds:** `1 <= refreshAge < 1,051,200`, `HEIGHT >= SELF.creationInfo._1 + refreshAge`, `0 <= keeperBounty <= 1,000 ERG`, `minReserve >= 0.001 ERG`, and `minTopUp >= 0.001 ERG` (blocking negative-`minTopUp` drain exploits).
2. **Application-Level Creation-Height Freshness Window:** `HEIGHT - 5 <= OUTPUTS(0).creationInfo._1 <= HEIGHT`. Rejects BOTH EIP-39-legal stale creation heights (`== SELF.creationInfo._1`) AND future creation heights (`> HEIGHT`).
3. **Bounded Bounty & Reserve Floor:** `SELF.value >= minReserve + keeperBounty`, `OUTPUTS(0).value >= SELF.value - keeperBounty`, and `OUTPUTS(0).value >= minReserve`.
4. **Immutable Asset & Parameter Lineage:** `propositionBytes`, `tokens`, `R4`, and `R5` must match `SELF` identically (strict `.isDefined && .get ==`).
5. **Solo Keeper Refresh (`INPUTS.size == 1 && OUTPUTS.size <= 3`):** Blocks multi-input double-satisfaction and cross-contract P2S capability-NFT co-spend hijacks on the 0-sig keeper path.
6. **P2PK-Only Sponsor Funding (`isSponsorTopUp`):** Requires `INPUTS.size <= 2` and every co-input to be a bare 36-byte unsized (`0x00..0x03 0x08 0xcd <33B>`) or 37-byte sized (`0x08..0x0b 0x23 0x08 0xcd <33B>`) P2PK box—permitting genuine P2PK sponsorship while blocking co-spending with any P2S `NftGatedTreasuryLock` companion contract.
7. **Unbricked Non-Identity Owner Override:** `sigmaProp(ownerPk != groupGenerator.exp(0.toBigInt)) && proveDlog(ownerPk)` rejects zero-scalar identity-point forgery and remains unconditionally spendable even if `R4` parameters are misconfigured.
