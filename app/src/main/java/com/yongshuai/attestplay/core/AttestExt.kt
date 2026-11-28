package com.yongshuai.attestplay.core

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import java.io.ByteArrayInputStream
import org.bouncycastle.asn1.ASN1InputStream

/**
 * Codec for the Android Key Attestation extension
 * (OID 1.3.6.1.4.1.11129.2.1.17), following the publicly documented
 * ASN.1 schema (KeyDescription / AuthorizationList / RootOfTrust).
 * This is a format exercise only: chains produced by this app are
 * rooted at the app's own CA, never at Google.
 */
object AttestExt {
    val OID = ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")

    const val LEVEL_SOFTWARE = 0
    const val LEVEL_TEE = 1
    const val LEVEL_STRONGBOX = 2

    const val BOOT_VERIFIED = 0
    const val BOOT_SELF_SIGNED = 1
    const val BOOT_UNVERIFIED = 2
    const val BOOT_FAILED = 3

    // Keymaster tag numbers used inside AuthorizationList.
    const val TAG_PURPOSE = 1
    const val TAG_ALGORITHM = 2
    const val TAG_KEY_SIZE = 3
    const val TAG_DIGEST = 5
    const val TAG_PADDING = 6
    const val TAG_EC_CURVE = 10
    const val TAG_RSA_PUBLIC_EXPONENT = 200
    const val TAG_MGF_DIGEST = 203
    const val TAG_ROLLBACK_RESISTANCE = 303
    const val TAG_EARLY_BOOT_ONLY = 305
    const val TAG_ACTIVE_DATETIME = 400
    const val TAG_ORIGINATION_EXPIRE_DATETIME = 401
    const val TAG_USAGE_EXPIRE_DATETIME = 402
    const val TAG_USAGE_COUNT_LIMIT = 405
    const val TAG_NO_AUTH_REQUIRED = 503
    const val TAG_USER_AUTH_TYPE = 504
    const val TAG_AUTH_TIMEOUT = 505
    const val TAG_ALLOW_WHILE_ON_BODY = 506
    const val TAG_TRUSTED_USER_PRESENCE_REQUIRED = 507
    const val TAG_TRUSTED_CONFIRMATION_REQUIRED = 508
    const val TAG_UNLOCKED_DEVICE_REQUIRED = 509
    const val TAG_CREATION_DATETIME = 701
    const val TAG_ORIGIN = 702
    const val TAG_ROOT_OF_TRUST = 704
    const val TAG_OS_VERSION = 705
    const val TAG_OS_PATCHLEVEL = 706
    const val TAG_ATTESTATION_APPLICATION_ID = 709
    const val TAG_ATTESTATION_ID_BRAND = 710
    const val TAG_ATTESTATION_ID_DEVICE = 711
    const val TAG_ATTESTATION_ID_PRODUCT = 712
    const val TAG_ATTESTATION_ID_SERIAL = 713
    const val TAG_ATTESTATION_ID_IMEI = 714
    const val TAG_ATTESTATION_ID_MEID = 715
    const val TAG_ATTESTATION_ID_MANUFACTURER = 716
    const val TAG_ATTESTATION_ID_MODEL = 717
    const val TAG_VENDOR_PATCHLEVEL = 718
    const val TAG_BOOT_PATCHLEVEL = 719
    const val TAG_DEVICE_UNIQUE_ATTESTATION = 720
    const val TAG_ATTESTATION_ID_SECOND_IMEI = 723
    const val TAG_MODULE_HASH = 724

    private val INT_TAGS = setOf(
        TAG_ALGORITHM, TAG_KEY_SIZE, TAG_EC_CURVE, TAG_RSA_PUBLIC_EXPONENT,
        TAG_ACTIVE_DATETIME, TAG_ORIGINATION_EXPIRE_DATETIME,
        TAG_USAGE_EXPIRE_DATETIME, TAG_USAGE_COUNT_LIMIT, TAG_USER_AUTH_TYPE,
        TAG_AUTH_TIMEOUT, TAG_CREATION_DATETIME, TAG_ORIGIN, TAG_OS_VERSION,
        TAG_OS_PATCHLEVEL, TAG_VENDOR_PATCHLEVEL, TAG_BOOT_PATCHLEVEL
    )
    private val SET_TAGS = setOf(TAG_PURPOSE, TAG_DIGEST, TAG_PADDING, TAG_MGF_DIGEST)
    private val NULL_TAGS = setOf(
        TAG_ROLLBACK_RESISTANCE, TAG_EARLY_BOOT_ONLY, TAG_NO_AUTH_REQUIRED,
        TAG_ALLOW_WHILE_ON_BODY, TAG_TRUSTED_USER_PRESENCE_REQUIRED,
        TAG_TRUSTED_CONFIRMATION_REQUIRED, TAG_UNLOCKED_DEVICE_REQUIRED,
        TAG_DEVICE_UNIQUE_ATTESTATION
    )
    private val OCTET_TAGS = setOf(
        TAG_ATTESTATION_APPLICATION_ID, TAG_ATTESTATION_ID_BRAND,
        TAG_ATTESTATION_ID_DEVICE, TAG_ATTESTATION_ID_PRODUCT,
        TAG_ATTESTATION_ID_SERIAL, TAG_ATTESTATION_ID_IMEI,
        TAG_ATTESTATION_ID_MEID, TAG_ATTESTATION_ID_MANUFACTURER,
        TAG_ATTESTATION_ID_MODEL, TAG_ATTESTATION_ID_SECOND_IMEI,
        TAG_MODULE_HASH
    )

    data class RootOfTrust(
        val verifiedBootKey: ByteArray,
        val deviceLocked: Boolean,
        val verifiedBootState: Int,
        val verifiedBootHash: ByteArray? = null
    )

    data class AppId(
        val packages: List<Pair<String, Long>>,
        val signatureDigests: List<ByteArray>
    )

    sealed class AuthValue {
        data class IntVal(val v: Long) : AuthValue()
        data class IntSet(val v: List<Long>) : AuthValue()
        object NullVal : AuthValue()
        data class Octets(val v: ByteArray) : AuthValue()
        data class Rot(val v: RootOfTrust) : AuthValue()
    }

    /** tag -> value, kept in ascending tag order. */
    class AuthorizationList(val entries: Map<Int, AuthValue>) {
        fun get(tag: Int): AuthValue? = entries[tag]
        fun isEmpty(): Boolean = entries.isEmpty()
    }

    data class KeyDescription(
        val attestationVersion: Int,
        val attestationSecurityLevel: Int,
        val keymasterVersion: Int,
        val keymasterSecurityLevel: Int,
        val attestationChallenge: ByteArray,
        val uniqueId: ByteArray,
        val softwareEnforced: AuthorizationList,
        val teeEnforced: AuthorizationList
    )

    // ---------------- encode ----------------

    private fun encodeRootOfTrust(rot: RootOfTrust): ASN1Sequence {
        val v = ASN1EncodableVector()
        v.add(DEROctetString(rot.verifiedBootKey))
        v.add(ASN1Boolean.getInstance(rot.deviceLocked))
        v.add(ASN1Enumerated(rot.verifiedBootState))
        if (rot.verifiedBootHash != null) v.add(DEROctetString(rot.verifiedBootHash))
        return DERSequence(v)
    }

    fun encodeAppId(appId: AppId): ByteArray {
        val pkgVec = ASN1EncodableVector()
        for ((name, version) in appId.packages) {
            val p = ASN1EncodableVector()
            p.add(DEROctetString(name.toByteArray(Charsets.UTF_8)))
            p.add(ASN1Integer(version))
            pkgVec.add(DERSequence(p))
        }
        val digVec = ASN1EncodableVector()
        for (d in appId.signatureDigests) digVec.add(DEROctetString(d))
        val root = ASN1EncodableVector()
        root.add(DERSet(pkgVec))
        root.add(DERSet(digVec))
        return DERSequence(root).encoded
    }

    private fun encodeAuthValue(tag: Int, value: AuthValue): ASN1Encodable =
        when (value) {
            is AuthValue.IntVal -> ASN1Integer(value.v)
            is AuthValue.IntSet -> {
                val vec = ASN1EncodableVector()
                for (i in value.v) vec.add(ASN1Integer(i))
                DERSet(vec)
            }
            is AuthValue.NullVal -> DERNull.INSTANCE
            is AuthValue.Octets -> DEROctetString(value.v)
            is AuthValue.Rot -> encodeRootOfTrust(value.v)
        }

    fun encodeAuthorizationList(list: AuthorizationList): ASN1Sequence {
        val vec = ASN1EncodableVector()
        for ((tag, value) in list.entries.toSortedMap()) {
            vec.add(DERTaggedObject(true, tag, encodeAuthValue(tag, value)))
        }
        return DERSequence(vec)
    }

    fun encodeKeyDescription(kd: KeyDescription): ASN1Sequence {
        val vec = ASN1EncodableVector()
        vec.add(ASN1Integer(kd.attestationVersion.toLong()))
        vec.add(ASN1Enumerated(kd.attestationSecurityLevel))
        vec.add(ASN1Integer(kd.keymasterVersion.toLong()))
        vec.add(ASN1Enumerated(kd.keymasterSecurityLevel))
        vec.add(DEROctetString(kd.attestationChallenge))
        vec.add(DEROctetString(kd.uniqueId))
        vec.add(encodeAuthorizationList(kd.softwareEnforced))
        vec.add(encodeAuthorizationList(kd.teeEnforced))
        return DERSequence(vec)
    }

    // ---------------- decode ----------------

    private fun decodeRootOfTrust(seq: ASN1Sequence): RootOfTrust {
        val key = ASN1OctetString.getInstance(seq.getObjectAt(0)).octets
        val locked = ASN1Boolean.getInstance(seq.getObjectAt(1)).isTrue
        val state = ASN1Enumerated.getInstance(seq.getObjectAt(2)).intValueExact()
        val hash = if (seq.size() > 3) ASN1OctetString.getInstance(seq.getObjectAt(3)).octets else null
        return RootOfTrust(key, locked, state, hash)
    }

    fun decodeAppId(der: ByteArray): AppId {
        val seq = ASN1Sequence.getInstance(readPrimitive(der))
        val pkgs = mutableListOf<Pair<String, Long>>()
        val pkgSet = ASN1Set.getInstance(seq.getObjectAt(0))
        for (o in pkgSet) {
            val p = ASN1Sequence.getInstance(o)
            val name = String(ASN1OctetString.getInstance(p.getObjectAt(0)).octets, Charsets.UTF_8)
            val ver = ASN1Integer.getInstance(p.getObjectAt(1)).value.toLong()
            pkgs.add(name to ver)
        }
        val digs = mutableListOf<ByteArray>()
        val digSet = ASN1Set.getInstance(seq.getObjectAt(1))
        for (o in digSet) digs.add(ASN1OctetString.getInstance(o).octets)
        return AppId(pkgs, digs)
    }

    private fun readPrimitive(der: ByteArray): ASN1Primitive =
        ASN1InputStream(ByteArrayInputStream(der)).use { it.readObject() }

    private fun decodeAuthValue(tag: Int, inner: ASN1Primitive): AuthValue = when {
        tag in INT_TAGS -> AuthValue.IntVal(ASN1Integer.getInstance(inner).value.toLong())
        tag in SET_TAGS -> {
            val set = ASN1Set.getInstance(inner)
            AuthValue.IntSet(set.map { ASN1Integer.getInstance(it).value.toLong() })
        }
        tag in NULL_TAGS -> AuthValue.NullVal
        tag == TAG_ROOT_OF_TRUST -> AuthValue.Rot(decodeRootOfTrust(ASN1Sequence.getInstance(inner)))
        tag in OCTET_TAGS -> AuthValue.Octets(ASN1OctetString.getInstance(inner).octets)
        else -> when (inner) {
            is ASN1Integer -> AuthValue.IntVal(inner.value.toLong())
            is ASN1OctetString -> AuthValue.Octets(inner.octets)
            is ASN1Set -> AuthValue.IntSet(inner.map { ASN1Integer.getInstance(it).value.toLong() })
            else -> AuthValue.Octets(inner.encoded)
        }
    }

    fun decodeAuthorizationList(seq: ASN1Sequence): AuthorizationList {
        val map = sortedMapOf<Int, AuthValue>()
        for (o in seq) {
            val tagged = ASN1TaggedObject.getInstance(o)
            val inner = tagged.baseObject as ASN1Primitive
            map[tagged.tagNo] = decodeAuthValue(tagged.tagNo, inner)
        }
        return AuthorizationList(map)
    }

    fun decodeKeyDescription(extValueDer: ByteArray): KeyDescription {
        val seq = ASN1Sequence.getInstance(readPrimitive(extValueDer))
        require(seq.size() == 8) { "KeyDescription must have 8 fields, got ${seq.size()}" }
        return KeyDescription(
            attestationVersion = ASN1Integer.getInstance(seq.getObjectAt(0)).value.toInt(),
            attestationSecurityLevel = ASN1Enumerated.getInstance(seq.getObjectAt(1)).intValueExact(),
            keymasterVersion = ASN1Integer.getInstance(seq.getObjectAt(2)).value.toInt(),
            keymasterSecurityLevel = ASN1Enumerated.getInstance(seq.getObjectAt(3)).intValueExact(),
            attestationChallenge = ASN1OctetString.getInstance(seq.getObjectAt(4)).octets,
            uniqueId = ASN1OctetString.getInstance(seq.getObjectAt(5)).octets,
            softwareEnforced = decodeAuthorizationList(ASN1Sequence.getInstance(seq.getObjectAt(6))),
            teeEnforced = decodeAuthorizationList(ASN1Sequence.getInstance(seq.getObjectAt(7)))
        )
    }
}
