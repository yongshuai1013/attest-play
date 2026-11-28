package com.yongshuai.attestplay.core

import java.security.cert.X509Certificate

/** Turns an X509Certificate into display rows (label, value). */
object CertInfo {

    data class Parsed(
        val rows: List<Pair<String, String>>,
        val keyDescription: AttestExt.KeyDescription?
    )

    private val keyUsageNames = listOf(
        "digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
        "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"
    )

    fun parse(cert: X509Certificate): Parsed {
        val rows = mutableListOf<Pair<String, String>>()
        rows.add("Subject" to cert.subjectX500Principal.name)
        rows.add("Issuer" to cert.issuerX500Principal.name)
        rows.add("序號 Serial" to cert.serialNumber.toString(16))
        rows.add("效期起 NotBefore" to Display.fmtTime(cert.notBefore.time))
        rows.add("效期迄 NotAfter" to Display.fmtTime(cert.notAfter.time))
        rows.add("簽名演算法" to cert.sigAlgName)
        rows.add("公鑰演算法" to cert.publicKey.algorithm)
        rows.add("公鑰指紋 SHA-256" to Display.sha256Hex(cert.publicKey.encoded))
        rows.add("證書指紋 SHA-256" to Display.sha256Hex(cert.encoded))
        val bc = cert.basicConstraints
        rows.add("BasicConstraints" to if (bc < 0) "非 CA" else "CA, pathLen=$bc")
        val ku = cert.keyUsage
        if (ku != null) {
            rows.add("KeyUsage" to keyUsageNames.filterIndexed { i, _ -> i < ku.size && ku[i] }.joinToString(", "))
        }
        val extOids = cert.criticalExtensionOIDs.orEmpty() + cert.nonCriticalExtensionOIDs.orEmpty()
        rows.add("Extensions" to extOids.joinToString(", "))

        var kd: AttestExt.KeyDescription? = null
        val extBytes = cert.getExtensionValue(AttestExt.OID.id)
        if (extBytes != null) {
            rows.add("Attestation 擴充" to "有（OID ${AttestExt.OID.id}）")
            try {
                // getExtensionValue returns the DER OCTET STRING wrapping the extension value.
                val inner = org.bouncycastle.asn1.ASN1OctetString.getInstance(
                    org.bouncycastle.asn1.ASN1InputStream(extBytes).use { it.readObject() }
                ).octets
                kd = AttestExt.decodeKeyDescription(inner)
                appendKeyDescription(rows, kd)
            } catch (e: Exception) {
                rows.add("Attestation 解析" to "失敗：${e.javaClass.simpleName}: ${e.message}")
            }
        } else {
            rows.add("Attestation 擴充" to "無")
        }
        return Parsed(rows, kd)
    }

    private fun appendKeyDescription(rows: MutableList<Pair<String, String>>, kd: AttestExt.KeyDescription) {
        rows.add("├ attestationVersion" to kd.attestationVersion.toString())
        rows.add("├ attestationSecurityLevel" to Display.levelName(kd.attestationSecurityLevel))
        rows.add("├ keymasterVersion" to kd.keymasterVersion.toString())
        rows.add("├ keymasterSecurityLevel" to Display.levelName(kd.keymasterSecurityLevel))
        rows.add("├ attestationChallenge" to Display.hex(kd.attestationChallenge))
        rows.add("├ uniqueId" to if (kd.uniqueId.isEmpty()) "（空）" else Display.hex(kd.uniqueId))
        appendAuthList(rows, "softwareEnforced", kd.softwareEnforced)
        appendAuthList(rows, "teeEnforced", kd.teeEnforced)
    }

    private fun appendAuthList(
        rows: MutableList<Pair<String, String>>,
        name: String,
        list: AttestExt.AuthorizationList
    ) {
        if (list.isEmpty()) {
            rows.add("├ $name" to "（空）")
            return
        }
        rows.add("├ $name" to "${list.entries.size} 項")
        for ((tag, value) in list.entries) {
            rows.add("│  ${Display.tagName(tag)} [$tag]" to Display.authValueText(tag, value))
            if (value is AttestExt.AuthValue.Rot) {
                val rot = value.v
                rows.add("│    verifiedBootKey" to Display.hex(rot.verifiedBootKey))
                rows.add("│    deviceLocked" to rot.deviceLocked.toString())
                rows.add("│    verifiedBootState" to Display.bootStateName(rot.verifiedBootState))
                if (rot.verifiedBootHash != null) {
                    rows.add("│    verifiedBootHash" to Display.hex(rot.verifiedBootHash))
                }
            }
        }
    }
}
