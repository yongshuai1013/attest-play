# AttestPlay

一個「自己當根」的證明鏈實驗 App：查看、驗證 attestation 格式證書鏈，並比較兩種來源。

## 兩種來源

1. **向系統 keystore 請求（主要）**：用 AndroidKeyStore 正規路徑
   （`KeyGenParameterSpec` + `setAttestationChallenge`，API 24+）生成鑰，
   以 `getCertificateChain()` 取回裝置簽發的 attestation 鏈。
   這條鏈由裝置（客體）的系統 keystore 簽發，**根依該實作而定**：
   真機多為廠商／Google 的硬體證明根，軟體 keymaster 的客體則可能是
   AOSP 軟體測試根——App 一律讀根證書 subject 原樣呈現，不加修飾。
   請求失敗時錯誤原文完整顯示，不假裝成功。
2. **自家根產生（次要）**：App 內全新生成自家根 CA
   （`CN=AEmu Play Root CA`）→ 中間證書（`CN=AEmu Play Intermediate`）
   → attestation 格式葉證書。安全層級欄位誠實填 `Software`，
   rootOfTrust 的 verifiedBootKey 是自家根公鑰雜湊。
   **這是自家世界裡自己當根的實驗鏈，與 Google 的證明鏈無關；
   驗證時的信任錨是自家根，不是 Google 根。**
   沒有使用任何外部 keybox 或他人證書材料。

## 功能

- 產生／請求：來源 1 可自訂或隨機 challenge、選 EC P-256／RSA 2048；
  來源 2 每次產生留紀錄（時間＋challenge＋葉指紋），重開沿用同一自家根。
- 查看：鏈列表 → 逐張解析（subject、issuer、序號、效期、簽名演算法、
  公鑰／證書指紋、attestation extension 逐欄位含兩個 enforced 清單與
  rootOfTrust 展開）。支援匯出／匯入 PEM。
- 驗證：逐段驗簽至根、查效期與 CA 旗標，最末明示信任錨是誰；
  竄改或外來鏈會驗出失敗並指出斷在哪一段（或指出根不是自家根）。

attestation extension（OID 1.3.6.1.4.1.11129.2.1.17）的 ASN.1
依 Google 公開文件結構自寫編解碼（BouncyCastle 實作）。

## 構建

GitHub Actions（workflow_dispatch）：先跑單元測試（離線自驗：
自家鏈產生→解析→驗鏈通過、竄改件在葉段驗出失敗、外來鏈根不符），
再構建 release 並以專案金鑰（secrets `ATTEST_KEYSTORE_B64` /
`ATTEST_KEYSTORE_PASSWORD`）簽名，產出 `AttestPlay.apk`（minSdk 23）。

注意：自家根的私鑰只存於 App 私有目錄，是實驗用鑰，不是硬體級保管。
