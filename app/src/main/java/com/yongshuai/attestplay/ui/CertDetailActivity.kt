package com.yongshuai.attestplay.ui

import android.app.Activity
import android.os.Bundle
import com.yongshuai.attestplay.ChainStore
import com.yongshuai.attestplay.SystemAttest
import com.yongshuai.attestplay.core.CertInfo

class CertDetailActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = ChainStore(this)
        val id = intent.getStringExtra(ChainActivity.EXTRA_RECORD_ID) ?: run { finish(); return }
        val index = intent.getIntExtra(EXTRA_INDEX, 0)
        val record = store.listRecords().firstOrNull { it.id == id } ?: run { finish(); return }
        val col = Ui.root(this)
        Ui.text(col, "證書內容", 20f, bold = true)
        try {
            val cert = store.loadChain(record)[index]
            val parsed = CertInfo.parse(cert)
            for ((label, value) in parsed.rows) {
                Ui.text(col, "$label：$value")
            }
        } catch (t: Throwable) {
            Ui.text(col, "解析失敗：\n" + SystemAttest.fullText(t))
        }
    }

    companion object {
        const val EXTRA_INDEX = "certIndex"
    }
}
