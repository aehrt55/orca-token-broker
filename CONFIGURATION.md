# 本機設定

固定使用目前 macOS 使用者家目錄下的 `Library/Application Support/OrcaTokenBroker/settings`。設定檔不從工作目錄或環境變數載入。目錄必須由本人持有，且不允許群組或其他使用者寫入。建議目錄權限 700、檔案權限 600。變更設定後，下次啟動的命令會重新讀取。

## signing.json

僅建置時讀取。填入 `team`（10 碼 Apple Team ID）和 `bundleID`（自己的反向網域識別碼）。建置後的 App 會包含簽署資訊。開發用成品及描述檔請留在本機。

## broker.json

| 欄位 | 用途 |
| --- | --- |
| owner、ownerID | GitHub App 擁有者及安裝帳號的小寫登入名稱與數字 ID。此版本要求兩者相同。 |
| servicePrefix | 專屬鑰匙圈服務名稱前綴。變更後會查詢另一個命名空間。 |
| apps | 每個 Orca 機器人一筆。各筆身分欄位不得重複。 |
| apps[].name、bot | Orca 機器人名稱與小寫 UUID。 |
| apps[].slug、client | GitHub App slug 和公開的 Client ID。 |
| apps[].id、install | GitHub App ID 和 installation ID，均為正整數。 |
| apps[].enabled | 只有明確設為 true 的身分可以參與派工與登錄。 |
| apps[].legacyService | 選填，原有本機鑰匙圈項目的服務名稱。省略時停用遷移。 |
| pluginKey | 選填。指定時，本機 GitHub 操作還會檢查該 Orca 開發外掛已載入且無須重新同意。 |
| scratchRoot | 選填，供 Git 快取 socket 使用的絕對路徑，使用不含空格的短路徑。省略或路徑不存在時使用系統暫存路徑。 |
| relay | 選填。省略時拒絕轉送。詳見下方。 |

只檢查 JSON 結構可執行 `bin/orca-gh validate-settings < examples/broker.example.json`，請使用建置後的執行檔。這個命令不安裝設定。用 `bin/orca-gh check-settings` 檢查真正的本機檔案及其權限。

## 金鑰登錄

此版本提供既有登入鑰匙圈的遷移入口。來源為本機 login 鑰匙圈的 generic password，服務名稱是該筆 legacyService，帳號是 App slug，內容為原有 RSA 私鑰的 DER 資料。沒有相容項目時，請先使用測試模式。工具不提供由 JSON、命令列或環境變數匯入私鑰的功能。

若已確認 iCloud 同步範圍與 GitHub App 身分，由本人在私人終端執行建置後的 `bin/orca-gh enroll DemoBot`，將 DemoBot 換成設定中的名稱。需要輸入確認文字並通過系統本人驗證，程式也會向 GitHub 核對 App 與安裝。原始項目保留，不覆蓋既有同步項目。用 `bin/orca-gh status DemoBot` 核對公開指紋。移除本機應用程式不會撤銷 GitHub 金鑰。

## 選用的轉送整合

此倉庫包含簽章端的檢查。轉送服務、配對、分支許可簽發和部署排程由使用者另行管理。只有具備這套基礎設施時才設定 relay。

- bot 對應已啟用的 apps[].name，label 對應本機 LaunchAgent。
- remoteID 為 Orca 遠端環境 UUID。remoteName 與 coordinatorName 必須符合兩端回報的名稱。
- grantDirectory 是相對於 OrcaTokenBroker 的許可目錄。轉送端限制命令格式，並要求寫入具備有效的派工與分支許可。

本機一般推送預設只要求內容寫入。若有意修改工作流程，可針對該次操作設定 `ORCA_GH_WORKFLOWS=1`。使用 `ORCA_GH_AUDIT=1` 可在撤銷後驗證拒絕結果。稽核輸出含 App、派工與儲存庫識別資料，請勿公開。

For an opt-in Tailscale userspace connection from a trusted client, see [userspace transport](deploy/USERSPACE.md).
