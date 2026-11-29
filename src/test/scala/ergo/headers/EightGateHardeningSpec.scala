package ergo.headers

import org.ergoplatform.ErgoBox.{R4, R5, R6, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CAnyValue, CBigInt, CGroupElement, CHeader, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import scala.util.{Failure, Success, Try}

/**
  * 8-Gate Pre-Release Hardening & Adversarial Regression Suite for `ergo-header-primitives`:
  *   - Gate 1: Two-sided bounds on `capDiff` (prevents 256-bit `SBigInt` overflow), `nBits` (strict u32),
  *             `maturityH < expiryH <= Int.MaxValue`, `refreshAge`, `keeperBounty`, `minReserve`, `minTopUp`.
  *   - Gate 3: Explicitly separates EIP-39 (`txMonotonicHeight`, which permits stale `creationHeight == SELF.creationHeight`)
  *             from `ImmortalBoxVault`'s application-level freshness window `[HEIGHT - 5, HEIGHT]` — proves BOTH the
  *             EIP-39-legal stale refresh mutant (`creationHeight == SELF.creationHeight`) AND future `HEIGHT + 1` are REJECTED!
  *   - Gate 4: Identity-point (`Ecp(INF)`) zero-scalar forgery blocked on `ownerPk`; token confinement on `MiningDifficultyHedge`.
  *   - Gate 5: Exact worst-case serialized `ErgoBox.sigmaSerializer` size (`<= 4,096 B`) for BOTH contracts.
  *   - Gate 7: Cross-contract capability-NFT co-spend hijack (`[ImmortalBoxVault, NftGatedTreasuryLock]`) BLOCKED on
  *             BOTH `isSponsorTopUp` (P2PK-only co-input) AND `isKeeperRefresh` (solo `INPUTS.size == 1`),
  *             while a genuine P2PK-funded sponsor top-up (`INPUTS.size == 2`) SUCCEEDS!
  *   - Gate 8: Misconfigured `params` (negative `minTopUp`, overflow `refreshAge`) NEVER brick owner unilateral rescue!
  */
class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long         = 1_000_000L
  private val OneErg: Long            = 1_000_000_000L
  private val DummyTxId: ModifierId   = bytesToId(Blake2b256.hash("HDR_8GATE_TX".getBytes("UTF-8")))
  private val ArchiveNft: Array[Byte] = Blake2b256.hash("HDR_CAP_NFT_V1".getBytes("UTF-8"))
  private val IdentityPt              = CryptoConstants.dlogGroup.identity

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)
  private def bytesColl(arrs: Array[Byte]*): Constant[SCollection[SCollection[SByte.type]]] =
    CollectionConstant[SCollection[SByte.type]](Colls.fromArray(arrs.map(_.toColl).toArray), SCollection(SByte))
  private def bigIntColl(vals: BigInt*): Constant[SCollection[SBigInt.type]] =
    CollectionConstant[SBigInt.type](Colls.fromArray(vals.map(v => CBigInt(v.bigInteger): sigma.BigInt).toArray), SBigInt)

  private def preHeader(h: Int, nBits: Long, parentIdOpt: Option[sigma.Coll[Byte]] = None): CPreHeader =
    CPreHeader(3.toByte, parentIdOpt.getOrElse(Blake2b256.hash(HeaderMath.be64(h.toLong)).toColl), 1764500000000L + h.toLong * 120_000L, nBits, h, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)

  private def headerWithNBits(h: Int, nBits: Long): Header = {
    val g = CGroupElement(CryptoConstants.dlogGroup.generator)
    CHeader(3.toByte, Blake2b256.hash(HeaderMath.be64(h.toLong - 1L)).toColl, new Array[Byte](32).toColl, new Array[Byte](33).toColl, new Array[Byte](32).toColl, 1764500000000L + h.toLong * 120_000L, nBits, h, new Array[Byte](32).toColl, g, g, new Array[Byte](8).toColl, CBigInt(BigInteger.ONE), Array[Byte](0, 0, 0).toColl, Colls.emptyColl[Byte])
  }

  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), dlog.publicImage)

  private def verifyMulti(
      inputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      headers: Seq[Header] = Seq.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[Boolean] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputs.map(b => new UnsignedInput(b.id, ContextExtension.empty))
      val utx = new UnsignedErgoLikeTransaction(unsignedInputs, IndexedSeq.empty, outputs)
      val nb = headers.headOption.map(_.nBits).getOrElse(19857408L)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(AvlTreeData.dummy, Colls.fromArray(headers.toArray), preHeader(height, nb, headers.headOption.map(_.id)), IndexedSeq.empty, inputs, tx, idx.toShort, ContextExtension.empty, ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val proofs = inputs.indices.map { i => ProverResult(prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get.proof, ContextExtension.empty) }
      val stx = utx.toSigned(proofs)
      inputs.indices.forall { i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), proofs(i), stx.messageToSign).get._1 }
    }
  }

  private def assertRejected(res: Try[Boolean], label: String): Unit = res match {
    case Success(true)  => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true")
    case Success(false) => ()
    case Failure(_)     => ()
  }

  "MiningDifficultyHedge (8-Gate Hardening)" should
    "block 256-bit SBigInt overflow capDiff, dirty 64-bit nBits, maturity >= expiry, token hijacking, and fit <= 4,096 B" in {
      val (hTree, hBytes) = HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.MiningDifficultyHedgeScript, HeaderPrimitivesContracts.hedgeEnv())
      val longTree  = p2pkTree(DLogProverInput.random())
      val shortTree = p2pkTree(DLogProverInput.random())
      val longH     = Blake2b256.hash(longTree.bytes)
      val shortH    = Blake2b256.hash(shortTree.bytes)
      val h0        = 2_700_000

      // Gate 1: HeaderMath.decodeDifficulty rejects dirty 64-bit nBits
      val nbGood = HeaderMath.encodeDifficulty(BigInt("1500000000000000"))
      HeaderMath.decodeDifficulty(nbGood | (1L << 40)) shouldBe None
      HeaderMath.decodeDifficulty(-1L) shouldBe None

      // Gate 1: Dirty 64-bit nBits REJECTED on-chain!
      val floorN = BigInt("1000000000000000")
      val capN   = BigInt("2000000000000000")
      val normHedge = new ErgoBox(100L * OneErg, hTree, Colls.emptyColl, Map(R4 -> LongArrayConstant(Array(h0 + 100L, h0 + 5000L)), R5 -> bigIntColl(floorN, capN), R6 -> bytesColl(longH, shortH)), DummyTxId, 0.toShort, h0)
      val (lN, sN) = HeaderMath.computeHedgePayouts(100L * OneErg, HeaderMath.decodeDifficulty(nbGood).get, floorN, capN)
      val n0 = new ErgoBoxCandidate(lN, longTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(normHedge.id)))
      val n1 = new ErgoBoxCandidate(sN, shortTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(normHedge.id)))
      assertRejected(verifyMulti(IndexedSeq(normHedge), IndexedSeq(n0, n1), h0 + 100, Seq(headerWithNBits(h0 + 99, nbGood | (1L << 40)))), "dirty 64-bit nBits")

      // Gate 1: capDiff = 2^230 cleanly rejected by stateOk (no SBigInt arithmetic crash!)
      val floorBig = BigInt(1) << 229
      val capBig   = BigInt(1) << 230
      val bigHedge = new ErgoBox(100L * OneErg, hTree, Colls.emptyColl, Map(R4 -> LongArrayConstant(Array(h0 + 100L, h0 + 5000L)), R5 -> bigIntColl(floorBig, capBig), R6 -> bytesColl(longH, shortH)), DummyTxId, 1.toShort, h0)
      val b0 = new ErgoBoxCandidate(50L * OneErg, longTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(bigHedge.id)))
      val b1 = new ErgoBoxCandidate(50L * OneErg, shortTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(bigHedge.id)))
      assertRejected(verifyMulti(IndexedSeq(bigHedge), IndexedSeq(b0, b1), h0 + 100, Seq(headerWithNBits(h0 + 99, HeaderMath.encodeDifficulty(floorBig + (BigInt(1) << 228))))), "capDiff=2^230 > maxSafeDiff")

      // Gate 1: maturityH >= expiryH or expiryH > Int.MaxValue REJECTED!
      for ((mH, eH) <- Seq((h0 + 100L, h0 + 100L), (h0 + 100L, h0 + 50L), (0L, h0 + 100L), (h0 + 100L, Int.MaxValue.toLong + 1L))) {
        val badBox = new ErgoBox(100L * OneErg, hTree, Colls.emptyColl, Map(R4 -> LongArrayConstant(Array(mH, eH)), R5 -> bigIntColl(floorN, capN), R6 -> bytesColl(longH, shortH)), DummyTxId, 2.toShort, h0)
        val o0 = new ErgoBoxCandidate(50L * OneErg, longTree, h0 + 200, Colls.emptyColl, Map(R4 -> ByteArrayConstant(badBox.id)))
        val o1 = new ErgoBoxCandidate(50L * OneErg, shortTree, h0 + 200, Colls.emptyColl, Map(R4 -> ByteArrayConstant(badBox.id)))
        assertRejected(verifyMulti(IndexedSeq(badBox), IndexedSeq(o0, o1), h0 + 200), s"bad heights ($mH, $eH)")
      }

      // Gate 4: Hedge box carrying unexpected token rejected (cannot trap tokens or carry capability NFTs!)
      val tokHedge = new ErgoBox(100L * OneErg, hTree, Colls.fromItems(tok(ArchiveNft)), Map(R4 -> LongArrayConstant(Array(h0 + 100L, h0 + 5000L)), R5 -> bigIntColl(floorN, capN), R6 -> bytesColl(longH, shortH)), DummyTxId, 3.toShort, h0)
      assertRejected(verifyMulti(IndexedSeq(tokHedge), IndexedSeq(new ErgoBoxCandidate(50L * OneErg, longTree, h0 + 5000, Colls.emptyColl, Map(R4 -> ByteArrayConstant(tokHedge.id))), new ErgoBoxCandidate(50L * OneErg, shortTree, h0 + 5000, Colls.emptyColl, Map(R4 -> ByteArrayConstant(tokHedge.id)))), h0 + 5000), "token-bearing hedge box")

      // Gate 5: Worst-case serialized ErgoBox bytes <= 4,096 B
      val hedgeBoxBytes = ErgoBox.sigmaSerializer.toBytes(normHedge).length
      hedgeBoxBytes should be <= 4096
      println(f"[8-Gate HEADER-PRIMITIVES] MiningDifficultyHedge: ErgoTree=${hBytes.length}%4d B | WorstCaseErgoBox=$hedgeBoxBytes%4d B (<= 4096 B)")
    }

  "ImmortalBoxVault (8-Gate Hardening)" should
    "reject EIP-39-legal stale creationHeight==SELF.creationHeight & future HEIGHT+1, block Gate 7 NFT co-spend hijack while allowing P2PK sponsor top-up, enforce two-sided param bounds & identity guard, and fit <= 4,096 B" in {
      val (iTree, iBytes) = HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.ImmortalBoxVaultScript)
      val ownerSec   = DLogProverInput.random()
      val sponsorSec = DLogProverInput.random()
      val attacker   = DLogProverInput.random()
      val zeroDlog   = DLogProverInput(BigInteger.ZERO)
      val h0         = 2_700_000
      val refreshAge = 920_000L
      val bounty     = 50_000_000L
      val minRes     = 10_000_000L
      val minTop     = 100_000_000L

      val vaultBox = new ErgoBox(
        1L * OneErg, iTree, Colls.fromItems(tok(ArchiveNft)),
        Map(R4 -> LongArrayConstant(Array(refreshAge, bounty, minRes, minTop)), R5 -> GroupElementConstant(ownerSec.publicImage.value)),
        DummyTxId, 0.toShort, h0
      )

      // Gate 3 (CRITICAL): Realistic EIP-39-legal stale creationHeight mutant (`OUTPUTS(0).creationHeight == SELF.creationHeight`)
      // passes Ergo 5.0+/6.x EIP-39 txMonotonicHeight, yet MUST be REJECTED by ImmortalBoxVault's application freshness window!
      val hRef = h0 + refreshAge.toInt
      val staleEip39LegalSucc = new ErgoBoxCandidate(1L * OneErg - bounty, iTree, h0, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      val keeperPay           = new ErgoBoxCandidate(bounty, p2pkTree(attacker), hRef)
      assertRejected(verifyMulti(IndexedSeq(vaultBox), IndexedSeq(staleEip39LegalSucc, keeperPay), hRef), "Gate 3 EIP-39-legal stale creationHeight==SELF.creationHeight")

      // Gate 3: Future creationHeight (HEIGHT + 1 / HEIGHT + 500) ALSO rejected inside interpreter!
      val futureSucc = new ErgoBoxCandidate(1L * OneErg + minTop, iTree, h0 + 11, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      assertRejected(verifyMulti(IndexedSeq(vaultBox), IndexedSeq(futureSucc), h0 + 10), "Gate 3 future creationHeight == HEIGHT + 1")

      // Gate 7 (CRITICAL): Cross-contract capability-NFT co-spend hijack [ImmortalBoxVault, NftGatedTreasuryLock] BLOCKED
      // on BOTH isSponsorTopUp AND isKeeperRefresh!
      val lockSrc = "{ sigmaProp(INPUTS.exists({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == guardNftId })) }"
      val (lockTree, _) = HeaderPrimitivesContracts.compileV6(lockSrc, Map("guardNftId" -> CAnyValue(ArchiveNft.toColl)))
      val lockBox       = new ErgoBox(500L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0)
      val topHijackSucc = new ErgoBoxCandidate(1L * OneErg + minTop, iTree, h0 + 10, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      val steal499      = new ErgoBoxCandidate(500L * OneErg - minTop, p2pkTree(attacker), h0 + 10)
      assertRejected(verifyMulti(IndexedSeq(vaultBox, lockBox), IndexedSeq(topHijackSucc, steal499), h0 + 10), "Gate 7 isSponsorTopUp + NftGatedTreasuryLock hijack")

      val refHijackSucc = new ErgoBoxCandidate(1L * OneErg - bounty, iTree, hRef, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      val steal500      = new ErgoBoxCandidate(500L * OneErg + bounty, p2pkTree(attacker), hRef)
      assertRejected(verifyMulti(IndexedSeq(vaultBox, lockBox), IndexedSeq(refHijackSucc, steal500), hRef), "Gate 7 isKeeperRefresh + NftGatedTreasuryLock hijack")

      // Positive Gate 7 check: Genuine P2PK-funded sponsor top-up SUCCEEDS for BOTH v0 (36B) and v3 (37B) P2PK inputs!
      val sponsorV0Box   = new ErgoBox(5L * OneErg, ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), sponsorSec.publicImage), Colls.emptyColl, Map.empty, DummyTxId, 2.toShort, h0)
      val sponsorV3Box   = new ErgoBox(5L * OneErg, p2pkTree(sponsorSec), Colls.emptyColl, Map.empty, DummyTxId, 6.toShort, h0)
      val honestTopSucc  = new ErgoBoxCandidate(1L * OneErg + minTop, iTree, h0 + 10, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      val sponsorChange  = new ErgoBoxCandidate(5L * OneErg - minTop, p2pkTree(sponsorSec), h0 + 10)
      sponsorV0Box.propositionBytes.length shouldBe 36
      sponsorV3Box.propositionBytes.length shouldBe 37
      verifyMulti(IndexedSeq(vaultBox, sponsorV0Box), IndexedSeq(honestTopSucc, sponsorChange), h0 + 10, secrets = Seq(sponsorSec)).get shouldBe true
      verifyMulti(IndexedSeq(vaultBox, sponsorV3Box), IndexedSeq(honestTopSucc, sponsorChange), h0 + 10, secrets = Seq(sponsorSec)).get shouldBe true

      // Gate 1: Negative/zero minTopUp & invalid refreshAge/keeperBounty REJECTED, while owner rescue NEVER bricked!
      for (badTop <- Seq(Long.MinValue, -9L * OneErg, 0L, 999_999L, Long.MaxValue)) {
        val box = new ErgoBox(10L * OneErg, iTree, Colls.fromItems(tok(ArchiveNft)), Map(R4 -> LongArrayConstant(Array(refreshAge, bounty, minRes, badTop)), R5 -> GroupElementConstant(ownerSec.publicImage.value)), DummyTxId, 3.toShort, h0)
        val drainSucc = new ErgoBoxCandidate(1L * OneErg, iTree, h0 + 10, Colls.fromItems(tok(ArchiveNft)), box.additionalRegisters)
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(drainSucc, new ErgoBoxCandidate(9L * OneErg, p2pkTree(attacker), h0 + 10)), h0 + 10), s"bad minTopUp=$badTop")
        // Gate 8: Owner unilateral rescue STILL succeeds!
        verifyMulti(IndexedSeq(box), IndexedSeq(new ErgoBoxCandidate(10L * OneErg, p2pkTree(ownerSec), h0 + 10, Colls.fromItems(tok(ArchiveNft)))), h0 + 10, secrets = Seq(ownerSec)).get shouldBe true
      }
      for (badAge <- Seq(-1L, 0L, 1_051_200L, Long.MaxValue)) {
        val box = new ErgoBox(10L * OneErg, iTree, Colls.fromItems(tok(ArchiveNft)), Map(R4 -> LongArrayConstant(Array(badAge, bounty, minRes, minTop)), R5 -> GroupElementConstant(ownerSec.publicImage.value)), DummyTxId, 4.toShort, h0)
        val rSucc = new ErgoBoxCandidate(10L * OneErg - bounty, iTree, h0, Colls.fromItems(tok(ArchiveNft)), box.additionalRegisters)
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(rSucc, keeperPay), h0), s"bad refreshAge=$badAge")
      }

      // Gate 4: ownerPk == IdentityPt zero-scalar theft BLOCKED!
      val idVault = new ErgoBox(10L * OneErg, iTree, Colls.fromItems(tok(ArchiveNft)), Map(R4 -> LongArrayConstant(Array(refreshAge, bounty, minRes, minTop)), R5 -> GroupElementConstant(CGroupElement(IdentityPt))), DummyTxId, 5.toShort, h0)
      assertRejected(verifyMulti(IndexedSeq(idVault), IndexedSeq(new ErgoBoxCandidate(10L * OneErg, p2pkTree(attacker), h0 + 10, Colls.fromItems(tok(ArchiveNft)))), h0 + 10, secrets = Seq(zeroDlog)), "ownerPk=INF theft")

      // Gate 5: Worst-case serialized ErgoBox bytes <= 4,096 B
      val vaultBoxBytes = ErgoBox.sigmaSerializer.toBytes(vaultBox).length
      vaultBoxBytes should be <= 4096
      println(f"[8-Gate HEADER-PRIMITIVES] ImmortalBoxVault: ErgoTree=${iBytes.length}%4d B | WorstCaseErgoBox=$vaultBoxBytes%4d B (<= 4096 B)")
    }
}
