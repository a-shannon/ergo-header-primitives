package ergo.headers

import scorex.util.encode.Base16
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-header-primitives`:
  *   - `demo`: compiles both Sigma v6 contracts, prints mainnet P2S addresses & sample Autolykos difficulty settlement math.
  *   - `node-parity <nodeBaseUrl>`: verifies 2/2 byte-for-byte parity against an official Ergo v6 reference node.
  */
object HeaderPrimitivesApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("============================================================================================")
    println("  ERGO HEADER PRIMITIVES — ORACLE-FREE PoW DERIVATIVES & IMMORTAL RENT KEEPERS (Sigma v6)")
    println("============================================================================================")
    val (hedgeTree, hedgeBytes) =
      HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.MiningDifficultyHedgeScript, HeaderPrimitivesContracts.hedgeEnv())
    val (immTree, immBytes) =
      HeaderPrimitivesContracts.compileV6(HeaderPrimitivesContracts.ImmortalBoxVaultScript)

    println(f"  [MiningDifficultyHedge] ErgoTree = ${hedgeBytes.length}%4d B | Mainnet P2S: ${HeaderPrimitivesContracts.p2sAddress(hedgeTree, mainnet = true).take(28)}...")
    println(s"    ErgoTreeHex: ${Base16.encode(hedgeBytes)}")
    println(f"  [ImmortalBoxVault     ] ErgoTree = ${immBytes.length}%4d B | Mainnet P2S: ${HeaderPrimitivesContracts.p2sAddress(immTree, mainnet = true).take(28)}...")
    println(s"    ErgoTreeHex: ${Base16.encode(immBytes)}")

    val floor = BigInt("1000000000000000") // 1.0 PH
    val cap   = BigInt("2000000000000000") // 2.0 PH
    val pot   = 100_000_000_000L           // 100 ERG pot
    println("\nSample Oracle-Free Autolykos Difficulty Settlement (100 ERG pot, 1.0 PH -> 2.0 PH):")
    Seq("1.00 PH" -> BigInt("1000000000000000"), "1.50 PH" -> BigInt("1500000000000000"), "2.00 PH" -> BigInt("2000000000000000")).foreach { case (lbl, d) =>
      val nb = HeaderMath.encodeDifficulty(d)
      val dec = HeaderMath.decodeDifficulty(nb).get
      val (lPay, sPay) = HeaderMath.computeHedgePayouts(pot, dec, floor, cap)
      println(f"  $lbl (nBits=0x${nb.toHexString}) -> Long=${lPay / 1e9}%6.3f ERG | Short=${sPay / 1e9}%6.3f ERG")
    }
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val hedgeSrc =
      s"""{
         |  val minBoxErg = 1000000L
         |${HeaderPrimitivesContracts.MiningDifficultyHedgeScript.stripPrefix("{")}""".stripMargin

    val immSrc = HeaderPrimitivesContracts.ImmortalBoxVaultScript

    val contracts = Seq("MiningDifficultyHedge" -> hedgeSrc, "ImmortalBoxVault" -> immSrc)
    val client    = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = HeaderPrimitivesContracts.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = HeaderPrimitivesContracts.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-22s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 2/2 HEADER PRIMITIVES CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
