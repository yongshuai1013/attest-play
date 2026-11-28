package com.yongshuai.attestplay.ui

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import com.yongshuai.attestplay.ChainStore
import com.yongshuai.attestplay.DeviceInputs
import com.yongshuai.attestplay.SystemAttest
import com.yongshuai.attestplay.core.Display
import com.yongshuai.attestplay.core.OwnChain
import java.security.SecureRandom
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private val bg = Executors.newSingleThreadExecutor()
    private lateinit var store: ChainStore
    private var challenge: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private lateinit var challengeView: TextView
    private lateinit var statusView: TextView
    private lateinit var ownRootView: TextView
    private lateinit var recordsCol: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ChainStore(this)
        val col = Ui.root(this)
        Ui.text(col, "AttestPlay", 22f, bold = true)
        Ui.text(
            col,
            "證明鏈實驗室。來源 1：向本裝置的系統 keystore 請求 attestation 鏈（根由該裝置實作決定，照實呈現）。" +
                "來源 2：本 App 自家根 CA 簽發的 attestation 格式鏈（根是自家的，不是 Google 的）。"
        )

        Ui.divider(col)
        Ui.header(col, "來源 1：向系統 keystore 請求")
        if (!SystemAttest.supported()) {
            Ui.text(col, SystemAttest.unsupportedReason())
        } else {
            challengeView = Ui.text(col, "challenge: " + Display.hex(challenge))
            val custom = EditText(this).apply { hint = "自訂 challenge（文字，可留空用上方隨機值）" }
            col.addView(custom)
            Ui.button(col, "換一組隨機 challenge") {
                challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
                challengeView.text = "challenge: " + Display.hex(challenge)
            }
            val group = RadioGroup(this).apply { orientation = RadioGroup.HORIZONTAL }
            val rbEc = RadioButton(this).apply { text = "EC P-256"; id = 1 }
            val rbRsa = RadioButton(this).apply { text = "RSA 2048"; id = 2 }
            group.addView(rbEc); group.addView(rbRsa); group.check(1)
            col.addView(group)
            Ui.button(col, "向系統 keystore 請求 attestation") {
                val ch = if (custom.text.isNotEmpty()) {
                    custom.text.toString().toByteArray(Charsets.UTF_8)
                } else challenge
                challenge = ch
                challengeView.text = "challenge: " + Display.hex(ch)
                statusView.text = "請求中…"
                bg.execute {
                    val outcome = SystemAttest.request(ch, group.checkedRadioButtonId == 2)
                    runOnUiThread {
                        when (outcome) {
                            is SystemAttest.Outcome.Ok -> {
                                val rec = store.addChain(
                                    ChainStore.SRC_SYSTEM, Display.hex(ch),
                                    outcome.alias, outcome.chain
                                )
                                statusView.text = "系統回傳 ${outcome.chain.size} 張證書，已存為紀錄。"
                                refreshRecords()
                                openChain(rec)
                            }
                            is SystemAttest.Outcome.Err -> {
                                statusView.text = "請求失敗（原文如下，未假裝成功）：\n" + outcome.text
                            }
                        }
                    }
                }
            }
        }

        Ui.divider(col)
        Ui.header(col, "來源 2：自家根產生")
        ownRootView = Ui.text(col, "自家根：讀取中…")
        Ui.button(col, "用自家根產生新證書") {
            statusView.text = "產生中…"
            bg.execute {
                try {
                    val ca = store.ensureOwnCa()
                    val ch = ByteArray(32).also { SecureRandom().nextBytes(it) }
                    val leaf = OwnChain.createLeaf(ca.root, ca.intermediate, DeviceInputs.leafInputs(this, ch))
                    val rec = store.addChain(
                        ChainStore.SRC_OWN, Display.hex(ch), null,
                        listOf(leaf.cert, ca.intermediate.cert, ca.root.cert)
                    )
                    runOnUiThread {
                        statusView.text = "已產生自家鏈（challenge ${Display.hex(ch).take(16)}…）。"
                        refreshOwnRoot()
                        refreshRecords()
                        openChain(rec)
                    }
                } catch (t: Throwable) {
                    runOnUiThread { statusView.text = "產生失敗：\n" + SystemAttest.fullText(t) }
                }
            }
        }

        Ui.divider(col)
        statusView = Ui.text(col, "")
        Ui.header(col, "紀錄")
        recordsCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(recordsCol)
        Ui.button(col, "匯入 PEM 查看") {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                type = "*/*"
                addCategory(Intent.CATEGORY_OPENABLE)
            }
            startActivityForResult(intent, REQ_IMPORT)
        }

        bg.execute { runOnUiThread { refreshOwnRoot(); refreshRecords() } }
    }

    private fun refreshOwnRoot() {
        val fp = store.ownRootFingerprint()
        ownRootView.text = if (fp == null) {
            "自家根：尚未建立（第一次產生時建立，之後重開沿用同一根）"
        } else {
            "自家根：${OwnChain.ROOT_SUBJECT}\n指紋 SHA-256：$fp"
        }
    }

    private fun refreshRecords() {
        recordsCol.removeAllViews()
        val records = store.listRecords()
        if (records.isEmpty()) {
            Ui.text(recordsCol, "（尚無紀錄）")
            return
        }
        for (rec in records) {
            val label = when (rec.source) {
                ChainStore.SRC_SYSTEM -> "系統 keystore"
                ChainStore.SRC_OWN -> "自家根"
                else -> "匯入"
            }
            Ui.button(recordsCol, "$label｜${Display.fmtTime(rec.createdAt)}｜${rec.certCount} 張｜葉指紋 ${rec.leafFingerprint.take(16)}…") {
                openChain(rec)
            }
        }
    }

    private fun openChain(rec: ChainStore.Record) {
        val intent = Intent(this, ChainActivity::class.java)
        intent.putExtra(ChainActivity.EXTRA_RECORD_ID, rec.id)
        startActivity(intent)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_IMPORT && resultCode == RESULT_OK) {
            val uri: Uri = data?.data ?: return
            bg.execute {
                try {
                    val text = contentResolver.openInputStream(uri)?.readBytes()?.let { String(it, Charsets.UTF_8) }
                        ?: throw IllegalStateException("讀不到檔案")
                    val certs = store.parsePem(text)
                    if (certs.isEmpty()) throw IllegalStateException("檔案裡沒有 CERTIFICATE 段")
                    val rec = store.addChain(ChainStore.SRC_IMPORTED, "", null, certs)
                    runOnUiThread {
                        statusView.text = "已匯入 ${certs.size} 張證書。"
                        refreshRecords()
                        openChain(rec)
                    }
                } catch (t: Throwable) {
                    runOnUiThread { statusView.text = "匯入失敗：\n" + SystemAttest.fullText(t) }
                }
            }
        }
    }

    companion object {
        private const val REQ_IMPORT = 41
    }
}
