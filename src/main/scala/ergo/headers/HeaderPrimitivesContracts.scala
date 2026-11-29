package ergo.headers

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Oracle-Free `CONTEXT.headers` Primitives & Decentralized Storage-Rent Keepers on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose Ergo-exclusive L1 primitives:
  *   1. `MiningDifficultyHedgeScript`:
  *        Oracle-free Autolykos v2 PoW Mining Difficulty / Hashrate linear collateralized derivative.
  *        Reads `CONTEXT.headers(0).nBits` directly from Ergo L1 PoW consensus (ZERO external oracle!),
  *        decodes exact 256-bit network difficulty on-chain, and settles Long (miner hedge) vs Short
  *        atomically along `[floorDiff, capDiff]` — with a 50/50 liveness fallback after `expiryHeight`.
  *   2. `ImmortalBoxVaultScript`:
  *        Decentralized Storage-Rent Keeper Bounty marketplace keeping dormant NFTs / archives / treasuries
  *        alive indefinitely before Ergo's 4-year (1,051,200-block) storage rent kicks in. Any permissionless
  *        keeper can refresh `creationInfo._1 >= HEIGHT - 5` once the box ages past `refreshAge` (e.g. 3.5 yrs)
  *        and collect a strictly bounded `keeperBounty`, while preserving all protected tokens and state identically.
  */
object HeaderPrimitivesContracts {

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = this.synchronized {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. MINING DIFFICULTY HEDGE (Oracle-Free Autolykos v2 `CONTEXT.headers(0).nBits` Linear Derivative)
  // =================================================================================================
  val MiningDifficultyHedgeScript: String =
    """{
      |  // R4: Coll(maturityHeight, expiryHeight)
      |  // R5: Coll(floorDiff, capDiff)  (exact 256-bit Autolykos v2 requiredDifficulty bounds, capped <= 2^184 - 1 to prevent SBigInt overflow)
      |  // R6: Coll(longPayoutHash, shortPayoutHash) (32-byte blake2b256(ErgoTree) each)
      |  val heights     = SELF.R4[Coll[Long]].get
      |  val bounds      = SELF.R5[Coll[BigInt]].get
      |  val payHashes   = SELF.R6[Coll[Coll[Byte]]].get
      |  val maxSafeDiff = byteArrayToBigInt(fromBase16("00ffffffffffffffffffffffffffffffffffffffffffffff"))
      |
      |  val stateOk =
      |    SELF.tokens.size == 0 &&
      |    heights.size == 2 &&
      |    heights(0) > 0L &&
      |    heights(0) < heights(1) &&
      |    heights(1) <= 2147483647L &&
      |    bounds.size == 2 &&
      |    bounds(0) > 0.toBigInt &&
      |    bounds(1) > bounds(0) &&
      |    bounds(1) <= maxSafeDiff &&
      |    payHashes.size == 2 &&
      |    payHashes(0).size == 32 &&
      |    payHashes(1).size == 32 &&
      |    SELF.value >= 2L * minBoxErg &&
      |    OUTPUTS.size >= 2
      |
      |  val maturityH = if (stateOk) heights(0) else 0L
      |  val expiryH   = if (stateOk) heights(1) else 0L
      |  val floorDiff = if (stateOk) bounds(0) else 1.toBigInt
      |  val capDiff   = if (stateOk) bounds(1) else 2.toBigInt
      |  val longH     = if (stateOk) payHashes(0) else Coll[Byte]()
      |  val shortH    = if (stateOk) payHashes(1) else Coll[Byte]()
      |
      |  // Prevent double-satisfaction across two hedges by requiring R4 == SELF.id on both payout receipts!
      |  val out0 = OUTPUTS(0)
      |  val out1 = OUTPUTS(1)
      |  val receiptsBound =
      |    blake2b256(out0.propositionBytes) == longH &&
      |    out0.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id &&
      |    blake2b256(out1.propositionBytes) == shortH &&
      |    out1.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |
      |  // Branch 0: Oracle-Free Consensus Settlement from CONTEXT.headers(0).nBits (maturityH <= HEIGHT < expiryH)
      |  val isConsensusSettle = if (stateOk && receiptsBound && HEIGHT.toLong >= maturityH && HEIGHT.toLong < expiryH && CONTEXT.headers.size >= 1) {
      |    val hdr0     = CONTEXT.headers(0)
      |    val nbU32Ok  = hdr0.nBits >= 0L && hdr0.nBits <= 4294967295L
      |    val nbBytes  = longToByteArray(hdr0.nBits) // big-endian 8B -> bytes(4..7) = [exp, m2, m1, m0]
      |    val exp      = if (nbBytes(4) < 0) nbBytes(4).toInt + 256 else nbBytes(4).toInt
      |    val m2       = nbBytes(5)
      |    val m1       = nbBytes(6)
      |    val m0       = nbBytes(7)
      |    val m2u      = if (m2 < 0) m2.toLong + 256L else m2.toLong
      |    val m1u      = if (m1 < 0) m1.toLong + 256L else m1.toLong
      |    val m0u      = if (m0 < 0) m0.toLong + 256L else m0.toLong
      |
      |    val nBitsValid = nbU32Ok && exp >= 3 && exp <= 32 && m2u < 128L && (m2u + m1u + m0u) > 0L
      |    if (nBitsValid) {
      |      val startPos = 32 - exp
      |      val pos32    = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31)
      |      val diffBE   = pos32.map({ (p: Int) =>
      |        if (p == startPos) m2
      |        else if (p == startPos + 1) m1
      |        else if (p == startPos + 2) m0
      |        else 0.toByte
      |      })
      |      val diffValid = diffBE(0) >= 0.toByte
      |      val obsDiff   = if (diffValid) byteArrayToBigInt(diffBE) else 0.toBigInt
      |      val clamped   = if (obsDiff <= floorDiff) floorDiff else (if (obsDiff >= capDiff) capDiff else obsDiff)
      |      val distBig   = (SELF.value - 2L * minBoxErg).toBigInt
      |      val longExtra = ((distBig * (clamped - floorDiff)) / (capDiff - floorDiff)).toLong
      |      val longPay   = minBoxErg + longExtra
      |      val shortPay  = SELF.value - longPay
      |
      |      diffValid &&
      |      out0.value >= longPay &&
      |      out1.value >= shortPay
      |    } else false
      |  } else false
      |
      |  // Branch 1: Liveness Fallback (HEIGHT >= expiryH -> 50/50 split so funds are never stranded)
      |  val half = SELF.value / 2L
      |  val isExpiryFallback =
      |    stateOk &&
      |    receiptsBound &&
      |    HEIGHT.toLong >= expiryH &&
      |    out0.value >= half &&
      |    out1.value >= (SELF.value - half)
      |
      |  sigmaProp(isConsensusSettle || isExpiryFallback)
      |}""".stripMargin

  // =================================================================================================
  // 2. IMMORTAL BOX VAULT (Decentralized Storage-Rent Keeper Bounty Marketplace)
  // =================================================================================================
  val ImmortalBoxVaultScript: String =
    """{
      |  // SELF.tokens: protected long-term archive NFT(s) / treasury assets preserved identically forever!
      |  // R4: Coll(refreshAge, keeperBounty, minReserveErg, minTopUpErg)
      |  // R5: GroupElement (non-identity ownerPk — full unilateral owner override anytime)
      |  val params     = SELF.R4[Coll[Long]].get
      |  val ownerPk    = SELF.R5[GroupElement].get
      |  val identityPt = groupGenerator.exp(0.toBigInt)
      |
      |  val paramsOk     = params.size == 4 && OUTPUTS.size >= 1
      |  val refreshAge   = if (paramsOk) params(0) else 920000L
      |  val keeperBounty = if (paramsOk) params(1) else 0L
      |  val minReserve   = if (paramsOk) params(2) else 1000000L
      |  val minTopUp     = if (paramsOk) params(3) else 10000000L
      |
      |  val succ = OUTPUTS(0)
      |  // Single-vault-per-tx guard prevents double-satisfaction across multiple immortal vaults!
      |  val singleVaultInTx = INPUTS.filter({ (b: Box) => b.propositionBytes == SELF.propositionBytes }).size == 1
      |
      |  // Application-level creation-height freshness window: [HEIGHT - 5, HEIGHT].
      |  // (Distinct from EIP-39 txMonotonicHeight, which permits stale creationHeight == SELF.creationHeight!)
      |  val statePreserved =
      |    paramsOk &&
      |    singleVaultInTx &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[Long]].isDefined && succ.R4[Coll[Long]].get == params &&
      |    succ.R5[GroupElement].isDefined && succ.R5[GroupElement].get == ownerPk &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.creationInfo._1 <= HEIGHT
      |
      |  // Branch 0: Permissionless Solo Keeper Refresh (valid ONLY once box age >= refreshAge, bounded bounty,
      |  // INPUTS.size == 1 && OUTPUTS.size <= 3 — blocks Gate 7 capability-NFT co-spend hijack!)
      |  val isKeeperRefresh =
      |    statePreserved &&
      |    refreshAge >= 1L && refreshAge < 1051200L &&
      |    keeperBounty >= 0L && keeperBounty <= 1000000000000L &&
      |    minReserve >= 1000000L && minReserve <= 1000000000000000L &&
      |    HEIGHT.toLong >= SELF.creationInfo._1.toLong + refreshAge &&
      |    SELF.value >= minReserve + keeperBounty &&
      |    succ.value >= SELF.value - keeperBounty &&
      |    succ.value >= minReserve &&
      |    INPUTS.size == 1 && OUTPUTS.size <= 3
      |
      |  // Branch 1: Permissionless Sponsorship Top-Up (anyone can fund decades more of rent protection!)
      |  // Strictly bounded minTopUp >= 1_000_000L AND any co-input MUST be a bare P2PK box (36B v0..v3 unsized
      |  // `0x00..0x03 0x08 0xcd <33B>` or 37B v0..v3 sized `0x08..0x0b 0x23 0x08 0xcd <33B>` — blocks Gate 7
      |  // co-spending with ANY P2S NftGatedTreasuryLock companion contract!)
      |  val onlyP2pkFunding =
      |    INPUTS.size <= 2 &&
      |    INPUTS.forall({ (b: Box) =>
      |      val pb = b.propositionBytes
      |      val isUnsizedP2pk =
      |        pb.size == 36 && pb(0) >= 0.toByte && pb(0) <= 3.toByte && pb(1) == 8.toByte && pb(2) == (-51).toByte
      |      val isSizedP2pk =
      |        pb.size == 37 && pb(0) >= 8.toByte && pb(0) <= 11.toByte && pb(1) == 35.toByte && pb(2) == 8.toByte && pb(3) == (-51).toByte
      |      b.id == SELF.id || isUnsizedP2pk || isSizedP2pk
      |    })
      |  val isSponsorTopUp =
      |    statePreserved &&
      |    onlyP2pkFunding &&
      |    minTopUp >= 1000000L && minTopUp <= 1000000000000000L &&
      |    SELF.value <= 9223372036854775807L - minTopUp &&
      |    succ.value >= SELF.value + minTopUp
      |
      |  // Branch 2: Owner Unilateral Control (withdraw, reconfigure bounty, or close vault anytime; never bricked by params!)
      |  sigmaProp(isKeeperRefresh || isSponsorTopUp) || (sigmaProp(ownerPk != identityPt) && proveDlog(ownerPk))
      |}""".stripMargin

  def hedgeEnv(minBoxErg: Long = HeaderMath.MinBoxErg): ScriptEnv = {
    require(minBoxErg >= HeaderMath.MinBoxErg, s"minBoxErg must be >= ${HeaderMath.MinBoxErg}")
    Map("minBoxErg" -> CAnyValue(minBoxErg))
  }
}
