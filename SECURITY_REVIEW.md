# `scan-skill-security` 1.0.1 資安審查

審查日期：2026-08-26
審查範圍：`SKILL.md`、UI metadata、靜態掃描器、安全匯出器與行為測試。

## 結論

此版本適合作為 Codex skill 的基本靜態分流掃描器。安全預設為 fail-closed：只要有中等以上發現或掃描覆蓋不完整，就不會用成功狀態放行。它不會執行目標內容、安裝依賴、跟隨 symlink、解壓縮封存檔或進行動態分析。

`NO_OBVIOUS_HIGH_RISK_INDICATORS` 只代表規則沒有發現明顯高風險指標，不等於安全認證。

## 1.0.1 P0 修正

| 風險 | 1.0.0 問題 | 1.0.1 修正 |
|---|---|---|
| 高 | `--fail-on high` 或 `--fail-on none` 可能讓 coverage 不完整的掃描回傳成功 | 新增 `INCOMPLETE` 結果；coverage 不完整固定 exit `3`，不受 finding threshold 影響 |
| 高 | UTF-16／UTF-32 script 可能被當成含 NUL 的文字，避開命令與 prompt 規則 | 支援 BOM 宣告的 UTF-16／UTF-32 與保守的無 BOM 偵測；不可靠解碼會產生 `LOSSY_TEXT_DECODE` 並標示 coverage 不完整 |
| 高 | `zipfile.infolist()` 在 entry limit 生效前可能先解析過大的 central directory | 在交給 `zipfile` 前驗證 EOCD、central directory byte size、實際 entry count、entry bounds 與 NUL filenames；ZIP64、多磁碟與超限格式 fail-closed |
| 中 | 讀取檔案 metadata 失敗只產生 finding，coverage 仍可能顯示完整 | `UNREADABLE_FILE` 現在同步標示 coverage 不完整 |
| 中 | 畸形 ZIP 只有 medium finding，沒有揭露 archive coverage 缺口 | `MALFORMED_ARCHIVE` 現在同步標示 coverage 不完整 |

## 1.0.0 已修正問題

| 風險 | 原問題 | 1.0.0 修正 |
|---|---|---|
| 高 | Git 模式在大小檢查前將整個 blob 載入記憶體，可被超大檔案造成記憶體耗盡 | Git blob 改為串流雜湊；加入單檔、總容量、檔案數、finding 數與 Git tree 上限 |
| 高 | Git 子程序繼承宿主 `GIT_*` 設定，partial clone 可能 lazy fetch，alternates 可能讀取隔離區外物件 | 清除繼承的 `GIT_*`，停用 lazy fetch、replace objects、互動登入與 file/ext protocol；拒絕 alternates、commondir、Git metadata link |
| 高 | `REVIEW` 預設仍回傳成功，CI 或自動流程可能放行 | 預設改為 `--fail-on medium`；`REVIEW` 與 `BLOCK` 回傳 exit `2` |
| 高 | 報告可以直接覆寫既有檔案，亦可寫入被掃描目標 | 預設使用 exclusive create；拒絕 target 內輸出與 symlink/junction；只有明確 `--overwrite` 才原子替換一般檔案 |
| 高 | 無效 UTF-8、控制字元、ADS、Windows device name 與大小寫碰撞可能造成報告注入或匯出覆蓋 | 嚴格 UTF-8、控制字元安全顯示、portable-path 驗證與 casefold collision 阻擋 |
| 中 | 本機目錄掃描存在 lstat/read TOCTOU | 使用 no-follow 檔案描述元，開啟前後核對 inode/device/size/mtime；偵測變更即標示覆蓋不完整 |
| 中 | 安全匯出器將 blob 整包載入記憶體，失敗時可能留下正式名稱的半成品 | 串流 byte-identical 匯出至隨機 staging directory，完整成功後才 rename；只接受完整 commit hash |
| 中 | ZIP、Office、PDF 與供應鏈檔案覆蓋不足 | 加入 ZIP entry/ratio/encryption/path/symlink 檢查、VBA/ActiveX、PDF active actions、dependency manifest 與 MCP 宣告偵測 |
| 中 | Prompt 惡意行為規則主要只有英文 | 加入繁體／簡體中文的憑證蒐集、隱瞞、權限繞過、提權與停用防護規則 |
| 中 | 大量重複命中可能膨脹報告與耗盡資源 | 每個 rule/file 僅保留第一筆，並加入全域 finding 上限；超限時 fail-closed |

## 驗證結果

- 正常 skill：無明顯高風險指標。
- 英文與中文 prompt override／隱瞞／憑證蒐集：阻擋。
- 下載即執行、encoded execution、反向 shell、LOLBins：阻擋。
- UTF-16 LE／BE、UTF-32 LE／BE 與無 BOM UTF-16LE 下載即執行樣本：阻擋且 coverage 完整。
- 無法可靠解碼的 active script：`INCOMPLETE`，所有 `--fail-on` 設定皆回傳 exit `3`。
- 偽裝 PE、Java class、WebAssembly、執行模式：偵測。
- PDF active content、Office VBA、ZIP traversal 與 archive symlink：偵測或阻擋；畸形或超限 ZIP：`INCOMPLETE`。
- Git alternates、target 內報告、既有報告覆寫、資源上限：fail-closed。
- 安全匯出後 18/18 個檔案的 SHA-256 與原始 Git blob 相同。
- 使用 1.0.1 回歸掃描指定 repo：coverage 完整時依 finding threshold 回傳；coverage 不完整時固定為 `INCOMPLETE`／exit `3`。
- Microsoft Defender 對 byte-identical 匯出副本回報 `found no threats`；簽章版本因權限不足無法讀取。

官方 `quick_validate.py` 在目前 Codex runtime 因缺少 PyYAML 而無法啟動。替代驗證已檢查 frontmatter 格式、允許欄位、命名、description 限制、未完成 placeholder、UI invocation metadata，並完整執行上述行為測試。

## 仍存在的限制

- 規則式靜態分析會有 false positive 與 false negative，無法偵測所有未知惡意邏輯。
- 未內建 YARA、惡意檔案信譽服務、套件漏洞資料庫或簽章驗證；需要額外可信工具時必須獨立授權。
- 不檢查所選 commit 之外的 Git history，也不證明 repo 擁有者或 commit 簽章可信。
- 不做動態分析、網路行為攔截、記憶體鑑識、steganography 或 parser exploit 驗證。
- Python runtime、Git 執行檔、作業系統與防毒引擎是此工具的信任根。
- 任何實際安裝都應先建立最小化副本、再次掃描精確安裝內容，再由使用者另行授權。
