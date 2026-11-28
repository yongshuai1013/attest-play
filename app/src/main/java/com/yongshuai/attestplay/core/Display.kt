package com.yongshuai.attestplay.core

import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object Display {
    fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    fun sha256Hex(bytes: ByteArray): String =
        hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun fmtTime(millis: Long): String {
        val f = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        f.timeZone = TimeZone.getDefault()
        return f.format(Date(millis))
    }

    fun levelName(v: Int): String = when (v) {
        0 -> "Software (0)"
        1 -> "TrustedEnvironment (1)"
        2 -> "StrongBox (2)"
        else -> "unknown ($v)"
    }

    fun bootStateName(v: Int): String = when (v) {
        0 -> "Verified (0)"
        1 -> "SelfSigned (1)"
        2 -> "Unverified (2)"
        3 -> "Failed (3)"
        else -> "unknown ($v)"
    }

    private val purposeNames = mapOf(
        0L to "ENCRYPT", 1L to "DECRYPT", 2L to "SIGN", 3L to "VERIFY",
        4L to "DERIVE_KEY", 5L to "WRAP_KEY", 6L to "AGREE_KEY", 7L to "ATTEST_KEY"
    )
    private val algorithmNames = mapOf(
        1L to "RSA", 3L to "EC", 32L to "AES", 33L to "TRIPLE_DES",
        128L to "HMAC", 129L to "SEED"
    )
    private val digestNames = mapOf(
        0L to "NONE", 1L to "MD5", 2L to "SHA1", 3L to "SHA-2 224",
        4L to "SHA-2 256", 5L to "SHA-2 384", 6L to "SHA-2 512",
        7L to "SHA-3 224", 8L to "SHA-3 256", 9L to "SHA-3 384", 10L to "SHA-3 512"
    )
    private val paddingNames = mapOf(
        1L to "NONE", 2L to "RSA_OAEP", 3L to "RSA_PSS",
        4L to "RSA_PKCS1_1_5_ENCRYPT", 5L to "RSA_PKCS1_1_5_SIGN", 64L to "PKCS7"
    )
    private val ecCurveNames = mapOf(
        0L to "P-224", 1L to "P-256", 2L to "P-384", 3L to "P-521", 4L to "CURVE_25519"
    )
    private val originNames = mapOf(
        0L to "GENERATED", 1L to "DERIVED", 2L to "IMPORTED",
        3L to "RESERVED", 4L to "SECURELY_IMPORTED"
    )

    fun tagName(tag: Int): String = when (tag) {
        AttestExt.TAG_PURPOSE -> "purpose"
        AttestExt.TAG_ALGORITHM -> "algorithm"
        AttestExt.TAG_KEY_SIZE -> "keySize"
        AttestExt.TAG_DIGEST -> "digest"
        AttestExt.TAG_PADDING -> "padding"
        AttestExt.TAG_EC_CURVE -> "ecCurve"
        AttestExt.TAG_RSA_PUBLIC_EXPONENT -> "rsaPublicExponent"
        AttestExt.TAG_MGF_DIGEST -> "mgfDigest"
        AttestExt.TAG_ROLLBACK_RESISTANCE -> "rollbackResistance"
        AttestExt.TAG_EARLY_BOOT_ONLY -> "earlyBootOnly"
        AttestExt.TAG_ACTIVE_DATETIME -> "activeDateTime"
        AttestExt.TAG_ORIGINATION_EXPIRE_DATETIME -> "originationExpireDateTime"
        AttestExt.TAG_USAGE_EXPIRE_DATETIME -> "usageExpireDateTime"
        AttestExt.TAG_USAGE_COUNT_LIMIT -> "usageCountLimit"
        AttestExt.TAG_NO_AUTH_REQUIRED -> "noAuthRequired"
        AttestExt.TAG_USER_AUTH_TYPE -> "userAuthType"
        AttestExt.TAG_AUTH_TIMEOUT -> "authTimeout"
        AttestExt.TAG_ALLOW_WHILE_ON_BODY -> "allowWhileOnBody"
        AttestExt.TAG_TRUSTED_USER_PRESENCE_REQUIRED -> "trustedUserPresenceRequired"
        AttestExt.TAG_TRUSTED_CONFIRMATION_REQUIRED -> "trustedConfirmationRequired"
        AttestExt.TAG_UNLOCKED_DEVICE_REQUIRED -> "unlockedDeviceRequired"
        AttestExt.TAG_CREATION_DATETIME -> "creationDateTime"
        AttestExt.TAG_ORIGIN -> "origin"
        AttestExt.TAG_ROOT_OF_TRUST -> "rootOfTrust"
        AttestExt.TAG_OS_VERSION -> "osVersion"
        AttestExt.TAG_OS_PATCHLEVEL -> "osPatchLevel"
        AttestExt.TAG_ATTESTATION_APPLICATION_ID -> "attestationApplicationId"
        AttestExt.TAG_ATTESTATION_ID_BRAND -> "attestationIdBrand"
        AttestExt.TAG_ATTESTATION_ID_DEVICE -> "attestationIdDevice"
        AttestExt.TAG_ATTESTATION_ID_PRODUCT -> "attestationIdProduct"
        AttestExt.TAG_ATTESTATION_ID_SERIAL -> "attestationIdSerial"
        AttestExt.TAG_ATTESTATION_ID_IMEI -> "attestationIdImei"
        AttestExt.TAG_ATTESTATION_ID_MEID -> "attestationIdMeid"
        AttestExt.TAG_ATTESTATION_ID_MANUFACTURER -> "attestationIdManufacturer"
        AttestExt.TAG_ATTESTATION_ID_MODEL -> "attestationIdModel"
        AttestExt.TAG_VENDOR_PATCHLEVEL -> "vendorPatchLevel"
        AttestExt.TAG_BOOT_PATCHLEVEL -> "bootPatchLevel"
        AttestExt.TAG_DEVICE_UNIQUE_ATTESTATION -> "deviceUniqueAttestation"
        AttestExt.TAG_ATTESTATION_ID_SECOND_IMEI -> "attestationIdSecondImei"
        AttestExt.TAG_MODULE_HASH -> "moduleHash"
        else -> "tag$tag"
    }

    private fun named(map: Map<Long, String>, v: Long): String =
        map[v]?.let { "$it ($v)" } ?: v.toString()

    /** Human-readable rendering of one AuthorizationList value. */
    fun authValueText(tag: Int, value: AttestExt.AuthValue): String = when (value) {
        is AttestExt.AuthValue.IntVal -> when (tag) {
            AttestExt.TAG_ALGORITHM -> named(algorithmNames, value.v)
            AttestExt.TAG_EC_CURVE -> named(ecCurveNames, value.v)
            AttestExt.TAG_ORIGIN -> named(originNames, value.v)
            AttestExt.TAG_CREATION_DATETIME,
            AttestExt.TAG_ACTIVE_DATETIME,
            AttestExt.TAG_ORIGINATION_EXPIRE_DATETIME,
            AttestExt.TAG_USAGE_EXPIRE_DATETIME ->
                "${value.v} (${fmtTime(value.v)})"
            else -> value.v.toString()
        }
        is AttestExt.AuthValue.IntSet -> {
            val map = when (tag) {
                AttestExt.TAG_PURPOSE -> purposeNames
                AttestExt.TAG_DIGEST, AttestExt.TAG_MGF_DIGEST -> digestNames
                AttestExt.TAG_PADDING -> paddingNames
                else -> emptyMap()
            }
            value.v.joinToString(", ", "{", "}") { named(map, it) }
        }
        is AttestExt.AuthValue.NullVal -> "(present)"
        is AttestExt.AuthValue.Octets ->
            if (tag == AttestExt.TAG_ATTESTATION_APPLICATION_ID) {
                try {
                    val appId = AttestExt.decodeAppId(value.v)
                    val pkgs = appId.packages.joinToString(", ") { "${it.first} v${it.second}" }
                    val digs = appId.signatureDigests.joinToString(", ") { hex(it) }
                    "packages=[$pkgs], signatureDigests=[$digs]"
                } catch (e: Exception) {
                    "0x" + hex(value.v)
                }
            } else {
                val asText = tryAscii(value.v)
                if (asText != null) "\"$asText\" (0x${hex(value.v)})" else "0x" + hex(value.v)
            }
        is AttestExt.AuthValue.Rot -> "(see rootOfTrust fields below)"
    }

    private fun tryAscii(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            if (c < 0x20 || c > 0x7E) return null
        }
        return String(bytes, Charsets.US_ASCII)
    }
}
