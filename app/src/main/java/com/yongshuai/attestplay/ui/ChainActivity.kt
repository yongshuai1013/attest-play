package com.yongshuai.attestplay.ui

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import com.yongshuai.attestplay.ChainStore
import com.yongshuai.attestplay.SystemAttest
import com.yongshuai.attestplay.core.ChainVerify
import com.yongshuai.attestplay.core.Display

class ChainActivity : Activity() {

    private lateinit var store: ChainStore
    private lateinit var record: ChainStore.Record
    private var pemText: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ChainStore(this)
        val id = intent.getStringExtra(EXTRA_RECORD_ID) ?: run { finish(); return }
        record = store.listRecords().firstOrNull { it.id == id } ?: run { finish(); return }
        val col = Ui.root(this)
        val sourceLabel = when (record.source) {
            ChainStore.SRC_SYSTEM -> "來源 1：系統 keystore"
            ChainStore.SRC_OWN -> "來源 2：自家根"
            else -> "匯入的鏈"
        }
        Ui.text(col, "證書鏈", 20f, bold = true)
        Ui.text(col, sourceLabel)
        Ui.text(col, "時間：${Display.fmtTime(record.createdAt)}")
        if (record.challengeHex.isNotEmpty()) {
            Ui.text(col, "challenge：${record.challengeHex}")
        }
        if (record.alias != null) {
            Ui.text(col, "keystore alias：${record.alias}")
        }
        Ui.divider(col)
        try {
            val certs = store.loadChain(record)
            pemText = store.toPem(certs)
            for ((i, cert) in certs.withIndex()) {
                val pos = when {
                    certs.size == 1 -> "單張證書"
                    i == 0 -> "葉證書（attestation）"
                    i == certs.size - 1 -> "根證書"
                    else -> "中間證書 #$i"
                }
                Ui.button(col, "$pos\n${cert.subjectX500Principal.name}\n指紋 ${ChainVerify.fingerprint(cert).take(24)}…") {
                    val intent = Intent(this, CertDetailActivity::class.java)
                    intent.putExtra(ChainActivity.EXTRA_RECORD_ID, record.id)
                    intent.putExtra(CertDetailActivity.EXTRA_INDEX, i)
                    startActivity(intent)
                }
            }
        } catch (t: Throwable) {
            Ui.text(col, "讀取此鏈失敗：\n" + SystemAttest.fullText(t))
        }
        Ui.divider(col)
        Ui.button(col, "驗證這條鏈") {
            val intent = Intent(this, VerifyActivity::class.java)
            intent.putExtra(ChainActivity.EXTRA_RECORD_ID, record.id)
            startActivity(intent)
        }
        Ui.button(col, "匯出 PEM（分享）") {
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, pemText)
            }
            startActivity(Intent.createChooser(send, "分享 PEM"))
        }
        Ui.button(col, "匯出 PEM（存檔）") {
            val create = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                type = "text/plain"
                addCategory(Intent.CATEGORY_OPENABLE)
                putExtra(Intent.EXTRA_TITLE, "attest-chain-${record.id}.pem")
            }
            startActivityForResult(create, REQ_SAVE)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_SAVE && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            contentResolver.openOutputStream(uri)?.use { it.write(pemText.toByteArray(Charsets.UTF_8)) }
        }
    }

    companion object {
        const val EXTRA_RECORD_ID = "recordId"
        private const val REQ_SAVE = 42
    }
}
