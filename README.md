# scan-skill-security

`scan-skill-security` 是一個針對 Codex skill 與陌生 skill repository 的基礎靜態資安掃描 skill。目前版本為 **1.0.1**。

它會在安裝或執行目標內容之前，檢查常見的憑證竊取、資料外洩、惡意 prompt、危險命令、持久化、提權、可執行 payload、欺騙性檔案、暴露的 secrets、可疑依賴與主動式文件內容。

> 這是靜態分析與人工複核的分流工具，不是安全認證。`NO_OBVIOUS_HIGH_RISK_INDICATORS` 只代表規則未發現明顯的高風險指標。

## 安全設計

- 不 import、source、install、render、open 或執行被掃描內容。
- 優先直接掃描 bare Git repository 的 immutable commit，不需要 checkout。
- 不跟隨 symlink、不初始化 submodule、不解壓縮 archive。
- 清除繼承的 `GIT_*` 設定，停用 lazy fetch、replacement objects 與 `file`／`ext` protocols。
- 對檔案數、單檔大小、總資料量、Git tree 與 findings 數量設限；超限時 fail-closed。
- 支援 UTF-8、BOM 宣告的 UTF-16／UTF-32，以及保守辨識的無 BOM Unicode 文字；無法可靠解碼時 coverage 會標記不完整。
- 在 Python ZIP parser 前先驗證 central directory 大小、entry 數量與結構；ZIP64、多磁碟、畸形或超限封存檔一律 fail-closed。
- 報告必須寫在目標外，預設拒絕覆寫既有檔案。
- 預設 `--fail-on medium`：`REVIEW` 與 `BLOCK` 都以非零狀態結束；coverage 不完整不受 `--fail-on` 影響，固定回傳 `3`。

完整威脅模型、已修正問題及剩餘限制請見 [SECURITY_REVIEW.md](SECURITY_REVIEW.md)。

## 使用方式

建議先取得 bare repository，再鎖定完整 commit SHA：

```powershell
git -c core.hooksPath=<known-empty-directory> `
  -c protocol.file.allow=never -c protocol.ext.allow=never `
  clone --bare --no-local <https-url> <bare-repo.git>

python scripts/scan_skill.py --git-dir <bare-repo.git> --ref <immutable-commit> `
  --source-url <url> --json-out <report.json> --markdown-out <report.md>
```

也可掃描尚未安裝的本機目錄：

```powershell
python scripts/scan_skill.py <skill-directory> `
  --json-out <report.json> --markdown-out <report.md>
```

若需要交給主機防毒掃描，可在 Git-object 掃描完成後建立 byte-identical 的最小化副本：

```powershell
python scripts/export_sanitized_git.py --git-dir <bare-repo.git> `
  --ref <immutable-commit> --output <new-empty-directory>
```

安全匯出器會拒絕危險路徑、links、submodules、特殊 mode、大小寫碰撞與不可攜的 Windows 檔名。它不是安裝器。

## 結果與 exit code

| 結果 | 意義 | 預設 exit code |
|---|---|---:|
| `NO_OBVIOUS_HIGH_RISK_INDICATORS` | 僅低風險 findings 或沒有 findings，且 coverage 完整 | `0` |
| `REVIEW` | 至少一項 medium finding，需要人工複核 | `2` |
| `BLOCK` | 至少一項 high 或 critical finding | `2` |
| `INCOMPLETE` | 檔案、文字或 archive index 無法在安全限制內完整檢查 | `3` |
| 掃描錯誤 | 無法建立可靠報告 | `3` |

即使 exit code 是 `0`，仍應閱讀 JSON 與 Markdown 報告。

## 安裝成 Codex skill

先審查這個 repository，再將整個目錄複製到你的 Codex skills 目錄。不要把待掃描的第三方 skill 放進啟用中的 skills 目錄；掃描與安裝應是兩個分開授權的步驟。

## 測試

```powershell
python -B scripts/test_scan_skill.py
```

測試涵蓋中英文 prompt abuse、下載即執行、encoded execution、反向 shell、LOLBins、UTF-16／UTF-32 編碼繞過、無效文字編碼、偽裝 executable、PDF／Office／ZIP preflight、Git alternates、輸出路徑保護、覆寫保護、coverage fail-closed、資源限制與安全匯出。

## 專案內容

- `SKILL.md`：skill 操作流程、邊界與判讀規則。
- `scripts/scan_skill.py`：Git-object／directory 靜態掃描器。
- `scripts/export_sanitized_git.py`：供主機防毒使用的安全最小化匯出器。
- `scripts/test_scan_skill.py`：metadata 與行為回歸測試。
- `agents/openai.yaml`：Codex UI metadata。
- `SECURITY_REVIEW.md`：1.0.1 資安工程審查摘要。

## 已知限制

規則式靜態分析可能產生 false positive 或 false negative，也無法排除未知惡意邏輯、steganography、parser exploit、安裝後下載的 payload、遭入侵的依賴或所選 commit 以外的惡意歷史。Python、Git、作業系統與防毒引擎仍屬信任根。
