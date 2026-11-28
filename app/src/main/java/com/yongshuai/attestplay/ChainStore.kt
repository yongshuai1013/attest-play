package com.yongshuai.attestplay

import android.content.Context
import com.yongshuai.attestplay.core.OwnChain
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.util.io.pem.PemReader
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.StringReader
import java.io.StringWriter
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

/** On-disk store: own CA keystore, chain PEM files, generation records. */
class ChainStore(private val context: Context) {

    data class Record(
        val id: String,
        val source: String, // SYSTEM | OWN | IMPORTED
        val createdAt: Long,
        val challengeHex: String,
        val leafFingerprint: String,
        val alias: String?,
        val certCount: Int
    )

    private val dir = File(context.filesDir, "chains").apply { mkdirs() }
    private val recordsFile = File(dir, "records.json")
    private val caFile = File(context.filesDir, "own-ca.p12")

    companion object {
        private val CA_PASSWORD = "attestplay-own-ca".toCharArray()
        const val SRC_SYSTEM = "SYSTEM"
        const val SRC_OWN = "OWN"
        const val SRC_IMPORTED = "IMPORTED"
    }

    // ---------- records ----------

    fun listRecords(): List<Record> {
        if (!recordsFile.exists()) return emptyList()
        val arr = JSONArray(recordsFile.readText())
        val out = mutableListOf<Record>()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            out.add(
                Record(
                    id = o.getString("id"),
                    source = o.getString("source"),
                    createdAt = o.getLong("createdAt"),
                    challengeHex = o.optString("challengeHex", ""),
                    leafFingerprint = o.optString("leafFingerprint", ""),
                    alias = o.optString("alias", "").ifEmpty { null },
                    certCount = o.optInt("certCount", 0)
                )
            )
        }
        return out.sortedByDescending { it.createdAt }
    }

    private fun appendRecord(r: Record) {
        val arr = if (recordsFile.exists()) JSONArray(recordsFile.readText()) else JSONArray()
        val o = JSONObject()
        o.put("id", r.id)
        o.put("source", r.source)
        o.put("createdAt", r.createdAt)
        o.put("challengeHex", r.challengeHex)
        o.put("leafFingerprint", r.leafFingerprint)
        o.put("alias", r.alias ?: "")
        o.put("certCount", r.certCount)
        arr.put(o)
        recordsFile.writeText(arr.toString())
    }

    fun addChain(
        source: String,
        challengeHex: String,
        alias: String?,
        certs: List<X509Certificate>
    ): Record {
        val id = System.currentTimeMillis().toString(36) + "-" +
            Integer.toHexString((Math.random() * 0xFFFF).toInt())
        File(dir, "$id.pem").writeText(toPem(certs))
        val rec = Record(
            id = id,
            source = source,
            createdAt = System.currentTimeMillis(),
            challengeHex = challengeHex,
            leafFingerprint = if (certs.isEmpty()) "" else com.yongshuai.attestplay.core.ChainVerify.fingerprint(certs.first()),
            alias = alias,
            certCount = certs.size
        )
        appendRecord(rec)
        return rec
    }

    fun loadChain(record: Record): List<X509Certificate> =
        parsePem(File(dir, "${record.id}.pem").readText())

    // ---------- PEM ----------

    fun toPem(certs: List<X509Certificate>): String {
        val sw = StringWriter()
        JcaPEMWriter(sw).use { w -> for (c in certs) w.writeObject(c) }
        return sw.toString()
    }

    fun parsePem(text: String): List<X509Certificate> {
        val out = mutableListOf<X509Certificate>()
        PemReader(StringReader(text)).use { reader ->
            while (true) {
                val obj = reader.readPemObject() ?: break
                if (obj.type == "CERTIFICATE") {
                    val holder = X509CertificateHolder(obj.content)
                    out.add(
                        org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                            .setProvider(OwnChain.BC).getCertificate(holder)
                    )
                }
            }
        }
        return out
    }

    // ---------- own CA ----------

    class OwnCa(val root: OwnChain.CaMaterial, val intermediate: OwnChain.CaMaterial)

    fun ownRootFingerprint(): String? {
        if (!caFile.exists()) return null
        return try {
            val ca = loadOwnCa()
            com.yongshuai.attestplay.core.ChainVerify.fingerprint(ca.root.cert)
        } catch (e: Exception) {
            null
        }
    }

    fun ensureOwnCa(): OwnCa {
        if (caFile.exists()) {
            try {
                return loadOwnCa()
            } catch (e: Exception) {
                // fall through and recreate
            }
        }
        val root = OwnChain.createRoot()
        val inter = OwnChain.createIntermediate(root)
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, CA_PASSWORD)
        ks.setKeyEntry("root", root.keyPair.private, CA_PASSWORD, arrayOf(root.cert))
        ks.setKeyEntry(
            "intermediate", inter.keyPair.private, CA_PASSWORD,
            arrayOf(inter.cert, root.cert)
        )
        caFile.outputStream().use { ks.store(it, CA_PASSWORD) }
        return OwnCa(root, inter)
    }

    private fun loadOwnCa(): OwnCa {
        val ks = KeyStore.getInstance("PKCS12")
        caFile.inputStream().use { ks.load(it, CA_PASSWORD) }
        val rootCert = ks.getCertificate("root") as X509Certificate
        val rootKey = ks.getKey("root", CA_PASSWORD) as PrivateKey
        val interCert = ks.getCertificate("intermediate") as X509Certificate
        val interKey = ks.getKey("intermediate", CA_PASSWORD) as PrivateKey
        return OwnCa(
            OwnChain.CaMaterial(KeyPair(rootCert.publicKey, rootKey), rootCert),
            OwnChain.CaMaterial(KeyPair(interCert.publicKey, interKey), interCert)
        )
    }
}
