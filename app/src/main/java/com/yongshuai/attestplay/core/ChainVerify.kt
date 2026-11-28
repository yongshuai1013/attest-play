package com.yongshuai.attestplay.core

import java.security.cert.X509Certificate

/**
 * Segment-by-segment chain verification.
 * Input order: leaf first, root last (the order both AndroidKeyStore
 * and this app's own generator produce).
 */
object ChainVerify {

    data class Segment(val label: String, val ok: Boolean, val detail: String)

    data class Result(
        val segments: List<Segment>,
        val allSignaturesOk: Boolean,
        val anchorSubject: String,
        val anchorFingerprint: String,
        val anchorIsOwnRoot: Boolean?,
        val verdict: String
    )

    fun fingerprint(cert: X509Certificate): String = Display.sha256Hex(cert.encoded)

    fun verify(chain: List<X509Certificate>, ownRootFingerprint: String?): Result {
        require(chain.isNotEmpty()) { "empty chain" }
        val segments = mutableListOf<Segment>()
        var sigOk = true

        fun posName(i: Int): String = when {
            i == 0 && chain.size > 1 -> "葉證書"
            i == chain.size - 1 -> "根證書"
            else -> "中間證書 #$i"
        }

        // signature segments: cert[i] signed by cert[i+1]
        for (i in 0 until chain.size - 1) {
            val label = "驗簽 ${posName(i)} ← ${posName(i + 1)}"
            try {
                chain[i].verify(chain[i + 1].publicKey, OwnChain.BC)
                segments.add(Segment(label, true, "簽名有效"))
            } catch (e: Exception) {
                sigOk = false
                segments.add(Segment(label, false, "${e.javaClass.simpleName}: ${e.message}"))
            }
        }
        // root self-signature
        val root = chain.last()
        val selfIssued = root.subjectX500Principal == root.issuerX500Principal
        try {
            root.verify(root.publicKey, OwnChain.BC)
            segments.add(
                Segment(
                    "根證書自簽", true,
                    if (selfIssued) "自簽有效（subject = issuer）" else "簽名有效，但 subject ≠ issuer（鏈未到自簽根）"
                )
            )
        } catch (e: Exception) {
            sigOk = false
            segments.add(Segment("根證書自簽", false, "${e.javaClass.simpleName}: ${e.message}"))
        }
        // validity windows
        for ((i, c) in chain.withIndex()) {
            try {
                c.checkValidity()
                segments.add(Segment("效期 ${posName(i)}", true, "在效期內"))
            } catch (e: Exception) {
                segments.add(Segment("效期 ${posName(i)}", false, "${e.javaClass.simpleName}: ${e.message}"))
            }
        }
        // CA flags
        for ((i, c) in chain.withIndex()) {
            val bc = c.basicConstraints
            if (i == 0 && chain.size > 1) {
                segments.add(
                    Segment(
                        "CA 旗標 ${posName(i)}", bc < 0,
                        if (bc < 0) "非 CA（正確）" else "竟是 CA（異常）"
                    )
                )
            } else {
                segments.add(
                    Segment(
                        "CA 旗標 ${posName(i)}", bc >= 0,
                        if (bc >= 0) "CA（pathLen=$bc）" else "非 CA（異常：鏈中間不是 CA）"
                    )
                )
            }
        }

        val anchorFp = fingerprint(root)
        val isOwn = ownRootFingerprint?.let { it.equals(anchorFp, ignoreCase = true) }
        val anchorSubject = root.subjectX500Principal.name
        val validityOk = segments.filter { it.label.startsWith("效期") }.all { it.ok }
        val verdict = when {
            !sigOk -> "驗證失敗：簽名鏈斷裂（見上方失敗段）"
            !validityOk -> "驗證失敗：有證書不在效期內"
            isOwn == true -> "驗證通過：整鏈通往本 App 自家根。信任錨 = 自家根（非 Google 根）"
            else -> "鏈內簽名自洽，但信任錨不是本 App 自家根：$anchorSubject"
        }
        return Result(segments, sigOk && validityOk, anchorSubject, anchorFp, isOwn, verdict)
    }
}
