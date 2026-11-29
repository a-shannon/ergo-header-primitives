package ergo.headers

import scorex.crypto.hash.Blake2b256
import java.nio.{ByteBuffer, ByteOrder}

/**
  * Exact Autolykos v2 compact `nBits` difficulty codec & linear payout math matching Ergo consensus
  * (`RequiredDifficulty.decodeCompactBits` / `encodeCompactBits`) + 4-year Storage Rent constants.
  *
  * Unlike Bitcoin (where `nBits` encodes target = smaller is harder), Ergo `Header.nBits` directly
  * encodes `requiredDifficulty: BigInt` (larger = higher network hashrate & mining difficulty!).
  */
object HeaderMath {

  /** Ergo consensus storage-rent period: 4 years at 2-minute blocks = 1,051,200 blocks. */
  val StorageRentPeriodBlocks: Int   = 1_051_200
  /** Default keeper refresh eligibility window: 3.5 years = 920,000 blocks (leaves ~6 months buffer). */
  val DefaultKeeperRefreshAge: Int   = 920_000
  /** Application-level creation-height freshness lag tolerance (5 blocks; distinct from EIP-39 txMonotonicHeight, which permits stale creationHeight == SELF.creationHeight). */
  val MaxCreationHeightLag: Int      = 5
  val MinBoxErg: Long                = 1_000_000L

  def be64(v: Long): Array[Byte] =
    ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  /**
    * Decode Ergo `Header.nBits` (unsigned 32-bit compact encoding) into exact 256-bit `requiredDifficulty`.
    * Rejects out-of-u32-range inputs, negative sign bit (`0x00800000`), zero mantissa, and exponent out of `[3, 32]`.
    */
  def decodeDifficulty(nBits: Long): Option[BigInt] = {
    if (nBits < 0L || nBits > 0xffffffffL) return None
    val exp      = ((nBits >>> 24) & 0xffL).toInt
    val mantissa = nBits & 0x007fffffL
    val negBit   = (nBits & 0x00800000L) != 0L
    if (mantissa == 0L || negBit || exp < 3 || exp > 32) None
    else Some(BigInt(mantissa) << (8 * (exp - 3)))
  }

  /** Encode a positive `BigInt` difficulty into Ergo compact `nBits` (32-bit unsigned stored in `Long`). */
  def encodeDifficulty(diff: BigInt): Long = {
    require(diff > 0, "Difficulty must be positive")
    val bytes = diff.toByteArray
    val (size, compact) =
      if (bytes.length <= 3) {
        val v = diff.toLong << (8 * (3 - bytes.length))
        (bytes.length, v)
      } else {
        val top3 = ((bytes(0) & 0xffL) << 16) | ((bytes(1) & 0xffL) << 8) | (bytes(2) & 0xffL)
        if ((top3 & 0x00800000L) != 0L) (bytes.length + 1, top3 >>> 8)
        else (bytes.length, top3)
      }
    ((size.toLong & 0xffL) << 24) | (compact & 0x00ffffffL)
  }

  /**
    * Exact linear hedge settlement split (matches `MiningDifficultyHedgeScript` nanoERG-for-nanoERG!):
    *   - `observed <= floorDiff`: Long receives `minBoxErg`, Short receives `pot - minBoxErg`
    *   - `observed >= capDiff`:   Long receives `pot - minBoxErg`, Short receives `minBoxErg`
    *   - In between: exact linear interpolation clamped within `[minBoxErg, pot - minBoxErg]`
    */
  def computeHedgePayouts(potErg: Long, observedDiff: BigInt, floorDiff: BigInt, capDiff: BigInt, minBoxErg: Long = MinBoxErg): (Long, Long) = {
    require(capDiff > floorDiff && potErg >= 2L * minBoxErg)
    val clamped =
      if (observedDiff <= floorDiff) floorDiff
      else if (observedDiff >= capDiff) capDiff
      else observedDiff
    val distributable = BigInt(potErg - 2L * minBoxErg)
    val longExtra     = ((distributable * (clamped - floorDiff)) / (capDiff - floorDiff)).toLong
    val longPay       = minBoxErg + longExtra
    val shortPay      = potErg - longPay
    (longPay, shortPay)
  }

  def hash32(label: String): Array[Byte] = Blake2b256.hash(label.getBytes("UTF-8"))
}
