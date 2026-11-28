package com.yongshuai.attestplay

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.PrintWriter
import java.io.StringWriter
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Source 1: ask the device's own keystore for an attestation chain
 * through the standard AndroidKeyStore path. Whatever the device
 * returns is shown as-is; failures are reported verbatim, never
 * dressed up as success.
 */
object SystemAttest {

    sealed class Outcome {
        data class Ok(val alias: String, val chain: List<X509Certificate>) : Outcome()
        data class Err(val text: String) : Outcome()
    }

    fun supported(): Boolean = Build.VERSION.SDK_INT >= 24

    fun unsupportedReason(): String =
        "此裝置 API ${Build.VERSION.SDK_INT} < 24，KeyGenParameterSpec.setAttestationChallenge 不可用；來源 1 需要 API 24+。"

    fun request(challenge: ByteArray, rsa: Boolean): Outcome {
        val alias = "attestplay.sys." + System.currentTimeMillis()
        return try {
            val spec = if (rsa) {
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                )
                    .setKeySize(2048)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                    .setAttestationChallenge(challenge)
                    .build()
            } else {
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                )
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build()
            }
            val gen = KeyPairGenerator.getInstance(
                if (rsa) KeyProperties.KEY_ALGORITHM_RSA else KeyProperties.KEY_ALGORITHM_EC,
                "AndroidKeyStore"
            )
            gen.initialize(spec)
            gen.generateKeyPair()
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            val chain = ks.getCertificateChain(alias)
                ?: return Outcome.Err("金鑰已生成，但 getCertificateChain($alias) 回傳 null（此實作不提供 attestation 鏈）")
            Outcome.Ok(alias, chain.filterIsInstance<X509Certificate>())
        } catch (t: Throwable) {
            Outcome.Err(fullText(t))
        }
    }

    fun fullText(t: Throwable): String {
        val sw = StringWriter()
        t.printStackTrace(PrintWriter(sw))
        return sw.toString()
    }
}
