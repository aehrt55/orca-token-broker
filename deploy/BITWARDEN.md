# macOS CLI 的 Bitwarden Secrets Manager 簽署來源

在這個 Rust 版本，部署端負責保管與交付每台機器的唯讀授權。兩台在同一 Bitwarden 專案讀取 michiru、mare 各自的 App 金鑰。Broker 不存取 Keychain，不需要 Apple Development、描述檔、entitlement 或 .app。既有 Swift 安裝不變。各 App 保有獨立金鑰與權限。群組租約和 client 需[整組升級](CHART.md)。

## 每台設定

- 使用 [broker.example.json](broker.example.json) 的完整 `signers` 清單。每個 App 只能有一個 `bitwarden` 來源。拒絕缺漏、null、重複、其他 provider、額外欄位、舊的 `access_group`、`service_prefix` 或 `token_file`。兩機使用相同的 apps.json 原檔及其 mapping。mapping 只涵蓋 apps.json，須另外比對非機密綁定。
- 同一程序的兩個別名必須共用 region、organization、project 和 machine_account。兩台只在 machine_account 使用各自核對過的不同 UUID，其他三項、每個別名的 secret UUID 和 public_sha256 逐一相同。不要重用不同別名的 secret 或公鑰。禁止使用同帳號的兩份授權代替獨立帳號。
- region 僅接受 Bitwarden 雲端的 `com` 或 `eu`。組織、專案與單一 secret 採小寫 UUID，secret 的 Key 必須完全等於別名。Value 為多行未加密 RSA PEM（PKCS#1 或 PKCS#8，DER 上限 4096 bytes）。由已核准的測試公鑰獨立算出小寫 SHA-256，格式為 PKCS#1 RSAPublicKey DER。例如 Bash 設 `set -o pipefail` 後執行 `openssl rsa -pubin -in app-public.pem -RSAPublicKey_out -outform DER | shasum -a 256`，確認命令成功才取第一欄。只使用公鑰。輪替 App 金鑰須重新核准 pin 並更新兩機，直接換值將於換取時被拒。
- 本次選用 `"repos": "installation"`，詳見[單庫授權](../RUST.md#依-app-安裝範圍選擇-repo)。範本保留明列清單，空清單仍全拒絕。兩機本機驗收設 `verify: true`、`commands: {}` 及 `local_commands: {"gh.api":true}`，網路入口須另行隔離。每次請求核對 App、owner、安裝及該 repo，限單庫、所需權限，DELETE 後以同次權杖核對 401。撤銷不明不交付結果，不能直接重送。健康檢查使用 App JWT。

## 啟動契約

1. 每台部署端從受信來源取得**本機**授權。先以管理清單驗證授權屬於本機指定的唯讀帳號與唯一專案，授權不可跨機搬移。設定中的 UUID 是用來核對部署的公開資料，無法從 SDK 讀取成功推斷帳號歸屬。不可用檔案、環境、plist、命令列、終端、剪貼簿或日誌傳遞。部署端須保護自身程序、記憶體與錯誤輸出，禁用傾印和追蹤。
2. 執行絕對路徑的 `gh-broker broker`，唯一必要環境為 `GH_BROKER_CONFIG` 指向受保護設定。標準輸入 fd 0 為專用匿名管道，只有部署端寫入。先送長度（兩個 byte、無號、大端序），再送 1 到 4096 byte 可見 ASCII（0x21 到 0x7e），立刻關閉全部寫端。無換行、無第二筆。程序檢查 FIFO 類型，不能辨別具名 FIFO，部署端必須使用匿名管道。非管道、長度不符、尾隨資料或讀取開始五秒內未收到 EOF 均於建立監聽前退出 77。失敗時不要自動重送。
3. 啟動階段將 fd 0 接到 /dev/null，讀完即釋放私有管道。Broker 的後續請求走 socket 或 TLS。client 的 stdin 維持原用途。授權留在程序記憶體，只在需要時經另一條私有管道傳給清空環境的固定 SDK 子程序。私鑰只經獨立回傳管道供 Broker 簽署，SDK 一般輸出丟棄。Rust 暫存使用 Zeroizing，不保證抹除 SDK、OS 或記憶體中的全部副本。
4. 成功讀入只表示封包正確。待所有別名的簽署、GitHub 身分及群組 Lease 健康通過再接流量。每個別名獨立快取 RSA 最多 60 秒，重取失敗後退避 5 秒，不用過期金鑰或其他來源。遠端撤權無法立即清掉已快取金鑰。更換機器授權須由部署端重新啟動並注入新值。每次冷啟都需要新的管道，無法提供授權就不能啟動。鎖屏或未登入能否取得授權由部署端負責，不假定已有無人值守供應服務。

[部署範例 launch.py](launch.py) 可從受信任的 Python 程序匯入，僅呼叫固定的 broker 模式。下列函式示範界面，部署端交入新建 bytearray，回傳的子程序仍須監督與回收。它不負責保存或取得授權。

```python
from launch import launch

def start_local(machine_credential):
    return launch("/opt/gh-broker/current/gh-broker",
                  "/opt/gh-broker/settings/broker.json", machine_credential)
```

在 checkout 執行 `tests/check-mac "$scratch"` 可用合成值驗證此入口，刻意設置無效 gh 路徑以在聯網前停止。`tests/check-rust "$scratch"` 會另以隔離 lab 程序完成雙機合成請求及同次撤銷驗證。

## 每台 Mac 的一次性準備

採用[官方 Python SDK](https://bitwarden.com/help/secrets-manager-sdk/) 2.1.0，Broker 只經短命子程序的匿名 stdin 管道提供本機授權，不需要把 machine token 放入 CLI 參數或環境。採短命程序以限制 SDK 卡住的時間，沒有新增常駐服務。代價是兩台都要有受信任的 Xcode 或 CLT Python 3.9+ 和相符的 macOS arm64 wheel。SDK 不隨 CLI 發布。

1. 從此 checkout 的根目錄在受保護的空白工作目錄下安裝到全新的 staging 目錄，使用預設的官方 PyPI。以下 `scratch` 需為已準備的私人絕對路徑。固定雜湊限指定 wheel。若無相符版本就停下，不得關閉驗證。

   ```sh
   test ! -e "$scratch/sdk" &&
   /usr/bin/python3 -IB -m pip --isolated install --disable-pip-version-check \
     --no-cache-dir --only-binary=:all: --require-hashes --no-compile \
     --target "$scratch/sdk" -r deploy/bitwarden-requirements.txt
   ```

2. 經核准後由本機管理員把完整 sdk 目錄安裝到固定的 `/Library/Application Support/gh-broker/bitwarden-2.1.0`。先核對父目錄與目標，不合併或覆寫既有目錄。套件樹使用 root 擁有的目錄與一般檔案，Broker 可讀取、不可寫入。拒絕 symlink、非預期 ACL 或非管理者可寫路徑。確認以下無憑證、無網路的預檢退出 0。

   ```sh
   env -i /usr/bin/python3 -IBS -c '
   import sys
   sys.path.append("/Library/Application Support/gh-broker/bitwarden-2.1.0")
   import bitwarden_sdk as b
   assert b.__version__ == "2.1.0"
   c = b.BitwardenClient(b.ClientSettings(api_url="https://api.bitwarden.com",
       identity_url="https://identity.bitwarden.com", device_type=b.DeviceType.SDK,
       user_agent="gh-broker/1"))
   assert callable(c.auth().login_access_token) and callable(c.secrets().get)'
   ```

3. 建立專用專案與兩個[獨立 machine accounts](https://bitwarden.com/help/machine-accounts/)，各限該專案唯讀，無其他直接或間接授權。分別核對[存取授權](https://bitwarden.com/help/access-tokens/)所屬帳號、期限及標籤。一次性寫入授權只用於本專案，匯入後立即撤銷並查回。兩機保留各自核准的讀取配置。

## 有人登入時的重啟

[session.py](session.py) 是部署端可匯入的前景監督程序。以私人 0700 執行目錄建立
`Session(root, expires, check, refresh, receive, launch, ready, drained).run()`。
expires 是已核對的 Unix 到期秒數，check 確認設定和本機身分，refresh 更新選主用短效授權。
receive(cancelled) 只在初次啟動呼叫一次，交回可清除的 bytearray。輸入介面由受信任部署端提供。
launch 使用上面的管道傳一份副本，ready(child) 限時檢查啟動結果，失敗應拋出例外。
收到停止或重啟命令時，部署端應先封住新請求，再讓 drained(child) 只在確認排空後回傳 True。
所有回呼都需自行設逾時。授權應預留足以完成回呼與撤銷的時間。

同一帳號呼叫 `request(root, op)` 送出 pause、resume、restart 或 stop，以 `status(root)`
查回監督程序狀態。running 不表示取得主租約。這些命令不重送應用請求。
登入工作階段內暫停子程序仍保留記憶體副本。結束監督、登出、整機重開或到期後須重新授權，
不設自動登入或磁碟備份。監督程序異常被殺時要另查子程序、租約和未決撤銷，不能把鎖釋放當作排空。
