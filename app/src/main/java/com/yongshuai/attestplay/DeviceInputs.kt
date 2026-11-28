package com.yongshuai.attestplay

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.yongshuai.attestplay.core.AttestExt
import com.yongshuai.attestplay.core.OwnChain
import java.security.MessageDigest

/** Honest on-device values for the own-chain leaf extension. */
object DeviceInputs {

    fun osVersionInt(): Int? {
        val parts = Build.VERSION.RELEASE.split(".")
        if (parts.isEmpty()) return null
        fun p(i: Int): Int = parts.getOrNull(i)?.toIntOrNull() ?: 0
        return p(0) * 10000 + p(1) * 100 + p(2)
    }

    fun osPatchLevelInt(): Int? {
        if (Build.VERSION.SDK_INT < 23) return null
        val s = Build.VERSION.SECURITY_PATCH // yyyy-MM-dd
        if (s.length < 7) return null
        val y = s.substring(0, 4).toIntOrNull() ?: return null
        val m = s.substring(5, 7).toIntOrNull() ?: return null
        return y * 100 + m
    }

    @Suppress("DEPRECATION")
    fun appId(context: Context): AttestExt.AppId {
        val pm = context.packageManager
        val pkg = context.packageName
        val info = pm.getPackageInfo(pkg, 0)
        val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
        val digests = mutableListOf<ByteArray>()
        if (Build.VERSION.SDK_INT >= 28) {
            val si = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
            val signers = si?.apkContentsSigners ?: emptyArray()
            for (sig in signers) {
                digests.add(MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()))
            }
        } else {
            val si = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            for (sig in si.signatures ?: emptyArray()) {
                digests.add(MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()))
            }
        }
        return AttestExt.AppId(listOf(pkg to version), digests)
    }

    fun leafInputs(context: Context, challenge: ByteArray): OwnChain.LeafInputs =
        OwnChain.LeafInputs(
            challenge = challenge,
            osVersion = osVersionInt(),
            osPatchLevel = osPatchLevelInt(),
            appId = appId(context),
            creationDateTime = System.currentTimeMillis()
        )
}
