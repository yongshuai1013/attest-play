package com.yongshuai.attestplay.core

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

/**
 * The app's own attestation-style CA hierarchy:
 *   CN=AEmu Play Root CA  ->  CN=AEmu Play Intermediate  ->  leaf
 * All keys are freshly generated in-app; nothing is borrowed from
 * any vendor. Security levels in the leaf extension honestly say
 * "Software".
 */
object OwnChain {
    const val ROOT_SUBJECT = "CN=AEmu Play Root CA, O=AEmu Play"
    const val INTERMEDIATE_SUBJECT = "CN=AEmu Play Intermediate, O=AEmu Play"
    const val LEAF_SUBJECT = "CN=AEmu Play Attestation, O=AEmu Play"

    val BC = BouncyCastleProvider()

    class CaMaterial(val keyPair: KeyPair, val cert: X509Certificate)

    private fun randomSerial(random: SecureRandom): BigInteger {
        val bytes = ByteArray(8)
        random.nextBytes(bytes)
        bytes[0] = (bytes[0].toInt() and 0x7F).toByte()
        val v = BigInteger(1, bytes)
        return if (v == BigInteger.ZERO) BigInteger.ONE else v
    }

    private fun rsaKeyPair(bits: Int): KeyPair =
        KeyPairGenerator.getInstance("RSA", BC).apply { initialize(bits) }.generateKeyPair()

    private fun ecKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC", BC).apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    private fun sign(
        builder: JcaX509v3CertificateBuilder,
        signerKey: java.security.PrivateKey
    ): X509Certificate {
        val signer = JcaContentSignerBuilder("SHA256withRSA")
            .setProvider(BC).build(signerKey)
        return JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(signer))
    }

    private fun caBuilder(
        issuer: X500Name, subject: X500Name, subjectKey: java.security.PublicKey,
        serial: BigInteger, notBefore: Date, notAfter: Date, pathLen: Int
    ): JcaX509v3CertificateBuilder {
        val b = JcaX509v3CertificateBuilder(issuer, serial, notBefore, notAfter, subject, subjectKey)
        val ext = JcaX509ExtensionUtils()
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(pathLen))
        b.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
        )
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(subjectKey))
        return b
    }

    fun createRoot(random: SecureRandom = SecureRandom()): CaMaterial {
        val kp = rsaKeyPair(2048)
        val name = X500Name(ROOT_SUBJECT)
        val now = System.currentTimeMillis()
        val builder = caBuilder(
            name, name, kp.public, randomSerial(random),
            Date(now - 60_000), Date(now + 20L * 365 * 24 * 3600 * 1000), 1
        )
        return CaMaterial(kp, sign(builder, kp.private))
    }

    fun createIntermediate(root: CaMaterial, random: SecureRandom = SecureRandom()): CaMaterial {
        val kp = rsaKeyPair(2048)
        val now = System.currentTimeMillis()
        val builder = caBuilder(
            X500Name.getInstance(root.cert.subjectX500Principal.encoded),
            X500Name(INTERMEDIATE_SUBJECT), kp.public, randomSerial(random),
            Date(now - 60_000), Date(now + 10L * 365 * 24 * 3600 * 1000), 0
        )
        val ext = JcaX509ExtensionUtils()
        builder.addExtension(
            Extension.authorityKeyIdentifier, false,
            ext.createAuthorityKeyIdentifier(root.cert.publicKey)
        )
        return CaMaterial(kp, sign(builder, root.keyPair.private))
    }

    /** Inputs for the leaf's attestation extension, gathered honestly by the caller. */
    class LeafInputs(
        val challenge: ByteArray,
        val osVersion: Int?,
        val osPatchLevel: Int?,
        val appId: AttestExt.AppId?,
        val creationDateTime: Long
    )

    class LeafMaterial(val keyPair: KeyPair, val cert: X509Certificate, val keyDescription: AttestExt.KeyDescription)

    fun createLeaf(
        root: CaMaterial,
        intermediate: CaMaterial,
        inputs: LeafInputs,
        random: SecureRandom = SecureRandom()
    ): LeafMaterial {
        val kp = ecKeyPair()
        val rootPubHash = MessageDigest.getInstance("SHA-256").digest(root.cert.publicKey.encoded)
        val swEntries = sortedMapOf<Int, AttestExt.AuthValue>()
        swEntries[AttestExt.TAG_PURPOSE] = AttestExt.AuthValue.IntSet(listOf(2, 3))
        swEntries[AttestExt.TAG_ALGORITHM] = AttestExt.AuthValue.IntVal(3)
        swEntries[AttestExt.TAG_KEY_SIZE] = AttestExt.AuthValue.IntVal(256)
        swEntries[AttestExt.TAG_DIGEST] = AttestExt.AuthValue.IntSet(listOf(4))
        swEntries[AttestExt.TAG_EC_CURVE] = AttestExt.AuthValue.IntVal(1)
        swEntries[AttestExt.TAG_NO_AUTH_REQUIRED] = AttestExt.AuthValue.NullVal
        swEntries[AttestExt.TAG_CREATION_DATETIME] = AttestExt.AuthValue.IntVal(inputs.creationDateTime)
        swEntries[AttestExt.TAG_ORIGIN] = AttestExt.AuthValue.IntVal(0)
        swEntries[AttestExt.TAG_ROOT_OF_TRUST] = AttestExt.AuthValue.Rot(
            AttestExt.RootOfTrust(
                verifiedBootKey = rootPubHash,
                deviceLocked = false,
                verifiedBootState = AttestExt.BOOT_UNVERIFIED
            )
        )
        if (inputs.osVersion != null) {
            swEntries[AttestExt.TAG_OS_VERSION] = AttestExt.AuthValue.IntVal(inputs.osVersion.toLong())
        }
        if (inputs.osPatchLevel != null) {
            swEntries[AttestExt.TAG_OS_PATCHLEVEL] = AttestExt.AuthValue.IntVal(inputs.osPatchLevel.toLong())
        }
        if (inputs.appId != null) {
            swEntries[AttestExt.TAG_ATTESTATION_APPLICATION_ID] =
                AttestExt.AuthValue.Octets(AttestExt.encodeAppId(inputs.appId))
        }
        val kd = AttestExt.KeyDescription(
            attestationVersion = 4,
            attestationSecurityLevel = AttestExt.LEVEL_SOFTWARE,
            keymasterVersion = 4,
            keymasterSecurityLevel = AttestExt.LEVEL_SOFTWARE,
            attestationChallenge = inputs.challenge,
            uniqueId = ByteArray(0),
            softwareEnforced = AttestExt.AuthorizationList(swEntries),
            teeEnforced = AttestExt.AuthorizationList(emptyMap())
        )
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(intermediate.cert.subjectX500Principal.encoded),
            randomSerial(random), Date(now - 60_000),
            Date(now + 2L * 365 * 24 * 3600 * 1000),
            X500Name(LEAF_SUBJECT), kp.public
        )
        val ext = JcaX509ExtensionUtils()
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.digitalSignature)
        )
        builder.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.public))
        builder.addExtension(
            Extension.authorityKeyIdentifier, false,
            ext.createAuthorityKeyIdentifier(intermediate.cert.publicKey)
        )
        builder.addExtension(AttestExt.OID, false, AttestExt.encodeKeyDescription(kd))
        val cert = sign(builder, intermediate.keyPair.private)
        return LeafMaterial(kp, cert, kd)
    }
}
