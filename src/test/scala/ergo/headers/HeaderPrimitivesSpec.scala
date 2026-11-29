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
import sigma.data.{AvlTreeData, CBigInt, CGroupElement, CHeader, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import scala.util.{Failure, Success, Try}

class HeaderPrimitivesSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("HEADER_PRIM_TX".getBytes("UTF-8")))
  private val ArchiveNft: Array[Byte] = Blake2b256.hash("IMMORTAL_ARCHIVE_NFT".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)

  private def bytesColl(arrs: Array[Byte]*): Constant[SCollection[SCollection[SByte.type]]] =
    CollectionConstant[SCollection[SByte.type]](
      Colls.fromArray(arrs.map(_.toColl).toArray),
      SCollection(SByte)
    )

  private def bigIntColl(vals: BigInt*): Constant[SCollection[SBigInt.type]] =
    CollectionConstant[SBigInt.type](
      Colls.fromArray(vals.map(v => CBigInt(v.bigInteger): sigma.BigInt).toArray),
      SBigInt
    )

  private def preHeader(h: Int, nBits: Long, parentIdOpt: Option[sigma.Coll[Byte]] = None): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = parentIdOpt.getOrElse(Blake2b256.hash(HeaderMath.be64(h.toLong)).toColl),
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = nBits,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def headerWithNBits(h: Int, nBits: Long): Header = {
    val g    = CGroupElement(CryptoConstants.dlogGroup.generator)
    val zero = new Array[Byte](32).toColl
    val root = new Array[Byte](33).toColl
    CHeader(
      3.toByte,
      Blake2b256.hash(HeaderMath.be64(h.toLong - 1L)).toColl,
      zero,
      root,
      zero,
      1764500000000L + h.toLong * 120_000L,
      nBits,
      h,
      zero,
      g,
      g,
      new Array[Byte](8).toColl,
      CBigInt(java.math.BigInteger.ONE),
      Array[Byte](0, 0, 0).toColl,
      Colls.emptyColl[Byte]
    )
  }

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      headers: Seq[Header] = Seq.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ContextExtension.empty)),
        IndexedSeq.empty,
        outputs
      )
      val nb = headers.headOption.map(_.nBits).getOrElse(19857408L)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.fromArray(headers.toArray),
          preHeader(height, nb, headers.headOption.map(_.id)),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ContextExtension.empty,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ContextExtension.empty)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long)], label: String): Unit = res match {
    case Success((true, cost)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _))   => ()
    case Failure(_)            => ()
  }

  // =================================================================================================
  // SUITE 1: MiningDifficultyHedge — Oracle-Free CONTEXT.headers(0).nBits Settlement
  // =================================================================================================
  "MiningDifficultyHedge (Oracle-Free CONTEXT.headers(0).nBits)" should
    "settle linear payouts across mid/spike/drop Autolykos difficulties, block premature/underpaid/unbound spends, and allow expiry fallback" in {
      println("\n=== 1. MINING DIFFICULTY HEDGE (Oracle-Free CONTEXT.headers(0).nBits) ===")
      val (tree, bytes) =
        HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.MiningDifficultyHedgeScript, HeaderPrimitivesContracts.hedgeEnv())
      bytes.length should be < 4096

      val longTree  = p2pkTree()
      val shortTree = p2pkTree()
      val longH     = Blake2b256.hash(longTree.bytes)
      val shortH    = Blake2b256.hash(shortTree.bytes)

      val floorDiff = BigInt("1000000000000000") // 1.0 PH
      val capDiff   = BigInt("2000000000000000") // 2.0 PH
      val h0        = 2_600_000
      val maturityH = h0 + 10_000
      val expiryH   = maturityH + 5_000
      val pot       = 100L * OneErg

      val hedgeBox = new ErgoBox(
        pot,
        tree,
        Colls.emptyColl,
        Map(
          R4 -> LongArrayConstant(Array(maturityH.toLong, expiryH.toLong)),
          R5 -> bigIntColl(floorDiff, capDiff),
          R6 -> bytesColl(longH, shortH)
        ),
        DummyTxId,
        0.toShort,
        h0
      )

      def receiptOut(value: Long, recipient: ErgoTree, h: Int): ErgoBoxCandidate =
        new ErgoBoxCandidate(value, recipient, h, Colls.emptyColl, Map(R4 -> ByteArrayConstant(hedgeBox.id)))

      // Case A: Mid-range Autolykos difficulty = 1.50 PH -> exact ~50/50 linear payout!
      val nbMid        = HeaderMath.encodeDifficulty(BigInt("1500000000000000"))
      val obsMid       = HeaderMath.decodeDifficulty(nbMid).get
      val (lMid, sMid) = HeaderMath.computeHedgePayouts(pot, obsMid, floorDiff, capDiff)
      val hdrMid       = Seq(headerWithNBits(maturityH - 1, nbMid))

      val (okMid, costMid) = verifySpend(hedgeBox, IndexedSeq(receiptOut(lMid, longTree, maturityH), receiptOut(sMid, shortTree, maturityH)), maturityH, hdrMid).get
      okMid shouldBe true
      println(f"[DifficultyHedge 1.50 PH Mid]   ErgoTree=${bytes.length}%4d B | BlockCost=$costMid%4d (${costMid / 10000.0}%.2f%%) | Long=${lMid / 1e9}%.3f Short=${sMid / 1e9}%.3f ERG")

      // Case B: Difficulty SPIKE (2.50 PH >= capDiff) -> Miner Long hedge receives 99.999 ERG!
      val nbHigh         = HeaderMath.encodeDifficulty(BigInt("2500000000000000"))
      val obsHigh        = HeaderMath.decodeDifficulty(nbHigh).get
      val (lHigh, sHigh) = HeaderMath.computeHedgePayouts(pot, obsHigh, floorDiff, capDiff)
      lHigh shouldBe (pot - HeaderMath.MinBoxErg)
      sHigh shouldBe HeaderMath.MinBoxErg
      val (okHigh, costHigh) = verifySpend(hedgeBox, IndexedSeq(receiptOut(lHigh, longTree, maturityH), receiptOut(sHigh, shortTree, maturityH)), maturityH, Seq(headerWithNBits(maturityH - 1, nbHigh))).get
      okHigh shouldBe true
      println(f"[DifficultyHedge 2.50 PH Spike] BlockCost=$costHigh%4d | Long=${lHigh / 1e9}%.3f Short=${sHigh / 1e9}%.3f ERG")

      // Case C: Difficulty DROP (0.50 PH <= floorDiff) -> Short receives 99.999 ERG!
      val nbLow        = HeaderMath.encodeDifficulty(BigInt("500000000000000"))
      val obsLow       = HeaderMath.decodeDifficulty(nbLow).get
      val (lLow, sLow) = HeaderMath.computeHedgePayouts(pot, obsLow, floorDiff, capDiff)
      lLow shouldBe HeaderMath.MinBoxErg
      sLow shouldBe (pot - HeaderMath.MinBoxErg)
      verifySpend(hedgeBox, IndexedSeq(receiptOut(lLow, longTree, maturityH), receiptOut(sLow, shortTree, maturityH)), maturityH, Seq(headerWithNBits(maturityH - 1, nbLow))).get._1 shouldBe true

      // NEGATIVE 1: Premature settlement at maturityH - 1 -> REJECTED!
      assertRejected(verifySpend(hedgeBox, IndexedSeq(receiptOut(lMid, longTree, maturityH - 1), receiptOut(sMid, shortTree, maturityH - 1)), maturityH - 1, hdrMid), "Premature settlement")

      // NEGATIVE 2: Shorting Long by 1 nanoERG -> REJECTED!
      assertRejected(verifySpend(hedgeBox, IndexedSeq(receiptOut(lMid - 1L, longTree, maturityH), receiptOut(sMid + 1L, shortTree, maturityH)), maturityH, hdrMid), "1-nanoERG Long underpayment")

      // NEGATIVE 3: Missing SELF.id receipt binding in R4 -> REJECTED!
      assertRejected(verifySpend(hedgeBox, IndexedSeq(new ErgoBoxCandidate(lMid, longTree, maturityH), receiptOut(sMid, shortTree, maturityH)), maturityH, hdrMid), "Missing SELF.id receipt binding")

      // POSITIVE EXPIRY FALLBACK (HEIGHT >= expiryH, 0 headers needed) -> exact 50/50 split!
      val (okExp, costExp) = verifySpend(hedgeBox, IndexedSeq(receiptOut(pot / 2L, longTree, expiryH), receiptOut(pot - pot / 2L, shortTree, expiryH)), expiryH).get
      okExp shouldBe true
      println(f"[DifficultyHedge Expiry 50/50]  BlockCost=$costExp%4d (liveness fallback, 0 headers)")
    }

  // =================================================================================================
  // SUITE 2: ImmortalBoxVault — Decentralized Storage-Rent Keeper Bounty Marketplace
  // =================================================================================================
  "ImmortalBoxVault (Storage-Rent Keeper Bounty Marketplace)" should
    "reward permissionless keepers after 3.5 years, reject early/greedy/backdated/NFT-stripping keepers, and allow sponsor top-ups & owner control" in {
      println("\n=== 2. IMMORTAL BOX VAULT (Storage-Rent Keeper Bounty Marketplace) ===")
      val (tree, bytes) = HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.ImmortalBoxVaultScript)
      bytes.length should be < 4096

      val ownerSec     = DLogProverInput.random()
      val keeperTree   = p2pkTree()
      val h0           = 2_700_000
      val refreshAge   = HeaderMath.DefaultKeeperRefreshAge.toLong // 920,000 blocks (~3.5 years)
      val keeperBounty = 50_000_000L                               // 0.05 ERG automatic bounty
      val minReserve   = 10_000_000L                               // 0.01 ERG floor
      val minTopUp     = 100_000_000L                              // 0.10 ERG min sponsor top-up
      val initErg      = 1L * OneErg                               // funds ~19 cycles (~66 years of immortality!)

      val vaultBox = new ErgoBox(
        initErg,
        tree,
        Colls.fromItems(tok(ArchiveNft)),
        Map(
          R4 -> LongArrayConstant(Array(refreshAge, keeperBounty, minReserve, minTopUp)),
          R5 -> GroupElementConstant(CGroupElement(ownerSec.publicImage.value))
        ),
        DummyTxId,
        0.toShort,
        h0
      )

      // POSITIVE 1: Permissionless Keeper refreshes box at h0 + 920,000 (~3.5 years) with ZERO owner signature & earns 0.05 ERG!
      val hRefresh = h0 + refreshAge.toInt
      val refreshedSucc = new ErgoBoxCandidate(
        initErg - keeperBounty,
        tree,
        hRefresh, // fresh creationInfo._1 == HEIGHT!
        Colls.fromItems(tok(ArchiveNft)),
        vaultBox.additionalRegisters
      )
      val keeperPay = new ErgoBoxCandidate(keeperBounty, keeperTree, hRefresh)
      val (okKeep, costKeep) = verifySpend(vaultBox, IndexedSeq(refreshedSucc, keeperPay), hRefresh).get
      okKeep shouldBe true
      println(f"[ImmortalBox Keeper Refresh]    ErgoTree=${bytes.length}%4d B | BlockCost=$costKeep%4d (${costKeep / 10000.0}%.2f%% | 0 owner sig, +0.05 ERG bounty!)")

      // NEGATIVE 1: Premature keeper refresh (1 block too early: hRefresh - 1) -> REJECTED!
      val earlySucc = new ErgoBoxCandidate(initErg - keeperBounty, tree, hRefresh - 1, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      assertRejected(verifySpend(vaultBox, IndexedSeq(earlySucc, keeperPay), hRefresh - 1), "Premature keeper refresh")

      // NEGATIVE 2: Greedy keeper skims bounty + 1 nanoERG -> REJECTED!
      val greedySucc = new ErgoBoxCandidate(initErg - keeperBounty - 1L, tree, hRefresh, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      assertRejected(verifySpend(vaultBox, IndexedSeq(greedySucc, new ErgoBoxCandidate(keeperBounty + 1L, keeperTree, hRefresh)), hRefresh), "Greedy keeper excess bounty")

      // NEGATIVE 3: Malicious keeper backdates creationInfo._1 by 6 blocks (application-level freshness check!) -> REJECTED!
      val backdatedSucc = new ErgoBoxCandidate(initErg - keeperBounty, tree, hRefresh - 6, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      assertRejected(verifySpend(vaultBox, IndexedSeq(backdatedSucc, keeperPay), hRefresh), "Backdated creationHeight > 5 blocks")

      // NEGATIVE 4: Malicious keeper strips the protected Archive NFT -> REJECTED!
      val strippedSucc = new ErgoBoxCandidate(initErg - keeperBounty, tree, hRefresh, Colls.emptyColl, vaultBox.additionalRegisters)
      assertRejected(verifySpend(vaultBox, IndexedSeq(strippedSucc, keeperPay), hRefresh), "Stripped archive NFT")

      // POSITIVE 2: Permissionless Sponsor Top-Up (+5 ERG -> funds 100 more refresh cycles = ~350 years!)
      val sponsorSucc = new ErgoBoxCandidate(initErg + 5L * OneErg, tree, h0 + 100, Colls.fromItems(tok(ArchiveNft)), vaultBox.additionalRegisters)
      val (okTop, costTop) = verifySpend(vaultBox, IndexedSeq(sponsorSucc), h0 + 100).get
      okTop shouldBe true
      println(f"[ImmortalBox Sponsor Top-Up]    BlockCost=$costTop%4d (+5 ERG -> +350 yrs rent runway!)")

      // POSITIVE 3: Owner unilateral withdrawal via proveDlog(ownerPk)
      val ownerOut = IndexedSeq(new ErgoBoxCandidate(initErg, p2pkTree(), h0 + 10, Colls.fromItems(tok(ArchiveNft))))
      val (okOwn, costOwn) = verifySpend(vaultBox, ownerOut, h0 + 10, secrets = Seq(ownerSec)).get
      okOwn shouldBe true
      println(f"[ImmortalBox Owner Override]    BlockCost=$costOwn%4d (proveDlog full control)")
    }
}
