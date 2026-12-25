# Orca Token Broker

[新版 Rust CLI](RUST.md) 提供 macOS Broker、Linux／macOS client 與隔離驗收。Linux worker 可依[下載與驗證說明](deploy/LINUX.md)安裝。可先讀[自備 EKS 部署指南](deploy/EKS.md)、[Helm Chart](deploy/CHART.md)和[主備、網路邊界和回退計畫](deploy/OPERATIONS.md)。兩版分開建置。下文為既有 Swift 版。

在 macOS 上，讓 Orca 的本機協調者與受派工作程序用 GitHub App 執行 Git 與 GitHub CLI 指令。每次操作只申請一個儲存庫所需的權限，同一次派工可以依序操作不同儲存庫。

這是可自行建置的原始碼。範例預設停用所有身分，倉庫不含簽署成品、正式設定、憑證或轉送服務。公開下載原始碼無須先登入 GitHub。

## 快速檢查

需要 macOS 13 以上、完整 Xcode、Python 3.9 以上。請用一般使用者執行。下列測試只在指定的既有目錄中建立短期建置目錄，不需要 Apple 開發團隊、Orca 工作階段、鑰匙圈或 GitHub App。

```sh
git clone https://github.com/aehrt55/orca-token-broker.git
cd orca-token-broker
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
./tests/check.py "$PWD/.."
```

測試涵蓋儲存庫與 API 路徑、權限推導、設定驗證、工作階段和派工失效。通過離線測試只代表程式與模擬資料符合預期。

## 設定與建置

1. 將下列兩份範例複製到個人設定目錄。已有的檔案會保留。請將登入設定留在原本的工具中。
2. 依[設定說明](CONFIGURATION.md)編輯本機檔案，使用自己的 Apple Team ID 和專屬 Bundle ID。兩份 JSON 都不應存放金鑰、密碼或 token。
3. 在 Xcode 完成開發團隊設定。指定一個尚不存在、位於原始碼目錄以外的輸出位置。建置工具預設使用已有的描述檔。首次需要 Xcode 管理描述檔和註冊本機時，明確加上 `--provision`。

```sh
umask 077
settings="$HOME/Library/Application Support/OrcaTokenBroker/settings"
mkdir -p "$settings"
cp -n examples/broker.example.json "$settings/broker.json"
cp -n examples/signing.example.json "$settings/signing.json"
chmod 600 "$settings/broker.json" "$settings/signing.json"
```

編輯完成後，在有空間的建置目錄旁執行下列指令。建置會檢查簽章、專屬鑰匙圈群組與自我測試，保留完整 App 和命令列入口。

```sh
package="$PWD/../broker-package"
./build.py "$package"
"$package/bin/orca-gh" check-settings
```

在另一台 Mac 上請使用該機適用的簽章與描述檔。兩機若要測試同步，必須使用相同的簽署身分群組、Bundle ID、服務前綴和已開啟鑰匙圈同步的 Apple 帳號。各台 Mac 的設定檔與 Orca 派工狀態由本機管理。

## 驗證與使用

- `./tests/pilot.py "$package"` 會在指定的 iCloud 鑰匙圈群組中建立隨機測試項目，驗證簽章與指紋，刪除該項目並檢查已移除。這是選用的單機整合測試。
- `"$package/bin/orca-gh" plan-gh api repos/example/demo` 可在設定的組織為 `example` 時檢查權限推導，不會向 GitHub 發出請求。
- 真實操作需要 Orca 桌面版安裝在 `/Applications/Orca.app`、Apple Git 和 `/opt/homebrew/bin/gh`。請先完成[金鑰登錄](CONFIGURATION.md#金鑰登錄)，只在指定的 Orca 工作階段把套件的 `bin` 放到 PATH 前面。
- 用 `command -v git`、`command -v gh` 核對兩個入口，再用 `gh auth status` 核對機器人、派工 ID 或協調者角色及 App slug。身分不符時請停止。身分查詢不代表 GitHub 已授權。
- Git 網路操作支援 clone、fetch、pull、push 和 ls-remote。GitHub CLI 支援部分 repo、pr、issue、run、workflow、variable、secret 和 api 指令。完整限制見 [cli.swift](src/cli.swift) 與 [main.swift](src/main.swift)。

## 信任範圍

請只在受信任的使用者帳號和工作目錄使用。此工具依賴 Orca CLI 的輸出格式、程序來源、簽署的應用程式和本機設定。它無法隔離遭控制的同帳號程序、Git hooks 或第三方工具。請另在 GitHub 限縮 App 的安裝範圍、權限和分支規則。

短效憑證會交給子程序或暫時的 Git 憑證快取。正常結束和可捕捉的錯誤會嘗試撤銷。強制中止或斷線可能使撤銷結果不明。遇到寫入結果不明，先查遠端狀態，避免自動重送。

鑰匙圈查詢設計參考 [Piotr Rojek 的 icloud-keychain](https://github.com/piotrrojek/icloud-keychain/blob/v2.0.0/src/keychain.zig)，保留[第三方授權聲明](THIRD-PARTY-LICENSE)。
