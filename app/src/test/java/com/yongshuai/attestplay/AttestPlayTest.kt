package com.yongshuai.attestplay

import com.yongshuai.attestplay.core.AttestExt
import com.yongshuai.attestplay.core.CertInfo
import com.yongshuai.attestplay.core.ChainVerify
import com.yongshuai.attestplay.core.Display
import com.yongshuai.attestplay.core.OwnChain
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Offline self-verification.
 * - Source 2 (own root): full generate -> parse -> verify, plus tamper.
 * - Source 1 (system keystore): the on-device request path cannot run
 *   on a JVM, so a stand-in "system-like" chain (different root
 *   subject, real attestation extension) is fed through the exact
 *   same parse/verify pipeline the app uses for system chains.
 */
class AttestPlayTest {

    private val challenge = ByteArray(32) { it.toByte() }

    private fun ownInputs() = OwnChain.LeafInputs(
        challenge = challenge,
        osVersion = 80100,
        osPatchLevel = 201812,
        appId = AttestExt.AppId(
            listOf("com.yongshuai.attestplay" to 1L),
            listOf(ByteArray(32) { 0x11.toByte() })
        ),
        creationDateTime = 1700000000000L
    )

    @Test
    fun ownChainGeneratesParsesAndVerifies() {
        val root = OwnChain.createRoot()
        val inter = OwnChain.createIntermediate(root)
        val leaf = OwnChain.createLeaf(root, inter, ownInputs())
        val chain = listOf(leaf.cert, inter.cert, root.cert)

        assertTrue(root.cert.subjectX500Principal.name.contains("CN=AEmu Play Root CA"))
        assertTrue(inter.cert.subjectX500Principal.name.contains("CN=AEmu Play Intermediate"))
        // issuer DER of each child must equal subject DER of its parent
        assertEquals(root.cert.subjectX500Principal, inter.cert.issuerX500Principal)
        assertEquals(inter.cert.subjectX500Principal, leaf.cert.issuerX500Principal)

        val parsed = CertInfo.parse(leaf.cert)
        val kd = parsed.keyDescription
        assertNotNull("leaf must carry the attestation extension", kd)
        kd!!
        assertEquals(AttestExt.LEVEL_SOFTWARE, kd.attestationSecurityLevel)
        assertEquals(AttestExt.LEVEL_SOFTWARE, kd.keymasterSecurityLevel)
        assertTrue(kd.attestationChallenge.contentEquals(challenge))
        assertEquals(0, kd.uniqueId.size)
        assertTrue(kd.teeEnforced.isEmpty())
        val rot = kd.softwareEnforced.get(AttestExt.TAG_ROOT_OF_TRUST) as AttestExt.AuthValue.Rot
        assertEquals(Display.sha256Hex(root.cert.publicKey.encoded), Display.hex(rot.v.verifiedBootKey))
        assertFalse(rot.v.deviceLocked)
        assertEquals(AttestExt.BOOT_UNVERIFIED, rot.v.verifiedBootState)
        val appIdOctets = kd.softwareEnforced.get(AttestExt.TAG_ATTESTATION_APPLICATION_ID) as AttestExt.AuthValue.Octets
        val appId = AttestExt.decodeAppId(appIdOctets.v)
        assertEquals("com.yongshuai.attestplay", appId.packages[0].first)

        val result = ChainVerify.verify(chain, ChainVerify.fingerprint(root.cert))
        assertTrue("verdict: ${result.verdict}", result.allSignaturesOk)
        assertEquals(true, result.anchorIsOwnRoot)
        assertTrue(result.verdict.contains("自家根"))
    }

    @Test
    fun tamperedLeafFailsAtLeafSegment() {
        val root = OwnChain.createRoot()
        val inter = OwnChain.createIntermediate(root)
        val leaf = OwnChain.createLeaf(root, inter, ownInputs())
        val der = leaf.cert.encoded.copyOf()
        // Flip one byte inside the subject name string ("AEmu Play Attestation"):
        // the DER still parses, but the TBS no longer matches the signature.
        val needle = "AEmu Play Attestation".toByteArray(Charsets.US_ASCII)
        var idx = -1
        for (i in 0..der.size - needle.size) {
            if (needle.indices.all { der[i + it] == needle[it] }) { idx = i; break }
        }
        assertTrue("subject bytes must be findable in DER", idx >= 0)
        der[idx + 3] = (der[idx + 3].toInt() xor 0x01).toByte()
        val tampered = parseDer(der)
        val result = ChainVerify.verify(listOf(tampered, inter.cert, root.cert), ChainVerify.fingerprint(root.cert))
        assertFalse(result.allSignaturesOk)
        val leafSeg = result.segments.first { it.label.contains("葉證書") && it.label.contains("驗簽") }
        assertFalse("tampered leaf must fail its signature segment", leafSeg.ok)
    }

    @Test
    fun systemLikeChainVerifiesWithVerbatimAnchor() {
        // Stand-in for a device-issued chain: different root subject
        // (like a software keymaster's test root), real extension.
        val rootKp = KeyPairGenerator.getInstance("RSA", OwnChain.BC).apply { initialize(2048) }.generateKeyPair()
        val rootName = X500Name("CN=Sample Software Attestation Root, O=Sample")
        val now = System.currentTimeMillis()
        val rootCert = selfSignedCa(rootKp, rootName, now)
        val leafKp = KeyPairGenerator.getInstance("EC", OwnChain.BC).apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val kd = AttestExt.KeyDescription(
            attestationVersion = 4,
            attestationSecurityLevel = AttestExt.LEVEL_SOFTWARE,
            keymasterVersion = 4,
            keymasterSecurityLevel = AttestExt.LEVEL_SOFTWARE,
            attestationChallenge = challenge,
            uniqueId = ByteArray(0),
            softwareEnforced = AttestExt.AuthorizationList(
                sortedMapOf(
                    AttestExt.TAG_CREATION_DATETIME to AttestExt.AuthValue.IntVal(now),
                    AttestExt.TAG_ORIGIN to AttestExt.AuthValue.IntVal(0)
                )
            ),
            teeEnforced = AttestExt.AuthorizationList(emptyMap())
        )
        val leafBuilder = JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(7), Date(now - 1000), Date(now + 86400000),
            X500Name("CN=Sample Attestation Key"), leafKp.public
        )
        leafBuilder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, BasicConstraints(false))
        leafBuilder.addExtension(AttestExt.OID, false, AttestExt.encodeKeyDescription(kd))
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(OwnChain.BC).build(rootKp.private)
        val leafCert = JcaX509CertificateConverter().setProvider(OwnChain.BC)
            .getCertificate(leafBuilder.build(signer))

        // The exact pipeline source 1 uses after getCertificateChain():
        val parsed = CertInfo.parse(leafCert)
        assertNotNull(parsed.keyDescription)
        assertTrue(parsed.keyDescription!!.attestationChallenge.contentEquals(challenge))
        val result = ChainVerify.verify(listOf(leafCert, rootCert), ownRootFingerprint = null)
        assertTrue(result.allSignaturesOk)
        assertTrue("anchor must be reported verbatim", result.anchorSubject.contains("Sample Software Attestation Root"))
        assertEquals(null, result.anchorIsOwnRoot)
    }

    @Test
    fun foreignChainDoesNotMatchOwnRoot() {
        val rootA = OwnChain.createRoot()
        val interA = OwnChain.createIntermediate(rootA)
        val leafA = OwnChain.createLeaf(rootA, interA, ownInputs())
        val rootB = OwnChain.createRoot()
        val result = ChainVerify.verify(
            listOf(leafA.cert, interA.cert, rootA.cert),
            ChainVerify.fingerprint(rootB.cert)
        )
        assertTrue(result.allSignaturesOk)
        assertEquals(false, result.anchorIsOwnRoot)
        assertTrue(result.verdict.contains("不是本 App 自家根"))
    }

    private fun selfSignedCa(kp: java.security.KeyPair, name: X500Name, now: Long): X509Certificate {
        val b = JcaX509v3CertificateBuilder(name, BigInteger.valueOf(1), Date(now - 1000), Date(now + 10L * 365 * 86400000), name, kp.public)
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, BasicConstraints(0))
        b.addExtension(
            org.bouncycastle.asn1.x509.Extension.keyUsage, true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(OwnChain.BC).build(kp.private)
        return JcaX509CertificateConverter().setProvider(OwnChain.BC).getCertificate(b.build(signer))
    }

    private fun parseDer(der: ByteArray): X509Certificate {
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(der.inputStream()) as X509Certificate
    }
}
