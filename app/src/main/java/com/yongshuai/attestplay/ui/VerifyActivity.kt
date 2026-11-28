package com.yongshuai.attestplay.ui

import android.app.Activity
import android.os.Bundle
import com.yongshuai.attestplay.ChainStore
import com.yongshuai.attestplay.SystemAttest
import com.yongshuai.attestplay.core.ChainVerify

class VerifyActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = ChainStore(this)
        val id = intent.getStringExtra(ChainActivity.EXTRA_RECORD_ID) ?: run { finish(); return }
        val record = store.listRecords().firstOrNull { it.id == id } ?: run { finish(); return }
        val col = Ui.root(this)
        Ui.text(col, "驗鏈結果", 20f, bold = true)
        try {
            val certs = store.loadChain(record)
            val result = ChainVerify.verify(certs, store.ownRootFingerprint())
            for (seg in result.segments) {
                Ui.text(col, (if (seg.ok) "✓ 通過" else "✗ 失敗") + "｜" + seg.label + "｜" + seg.detail)
            }
            Ui.divider(col)
            Ui.text(col, "信任錨（鏈的根）：")
            Ui.text(col, "Subject：" + result.anchorSubject)
            Ui.text(col, "根指紋 SHA-256：" + result.anchorFingerprint)
            Ui.text(col, result.verdict, 16f, bold = true)
        } catch (t: Throwable) {
            Ui.text(col, "驗證執行失敗：\n" + SystemAttest.fullText(t))
        }
    }
}
