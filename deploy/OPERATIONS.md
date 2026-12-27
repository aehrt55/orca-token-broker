# Broker 切換與回退演練

以下步驟只供核准窗口使用。現在可以先跑 [離線驗收](../RUST.md)。請保留原啟動器與認證設定，候選版不覆寫舊服務。第一版不讀派工、不保存回執、不提供 whoami，也沒有 Pod 與 App 的對照表。

## 所有 App 共用一筆 Lease 選主

由部署者按[自備 EKS 指南](EKS.md)或自己的 IaC 預建 [Kubernetes Lease](https://kubernetes.io/docs/concepts/architecture/leases/)，再分別完成[兩機預檢、人工換證與短效授權](DECISION.md)。驗收前先核對兩機的目標檔摘要相同、獨立網路路徑可用，各有自己的最小授權。不要給 worker 這個 Role、kubeconfig 或 Lease token。

- 以 [resourceVersion 條件更新](https://kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources) 仲裁。首次通過全部 App 的 JWT 簽署與 GitHub App／installation 驗證且更新成功的程序為 primary。每 5 秒續租一次，各 App 分別檢查簽章，每 60 秒複驗 GitHub（每次讀取最多 3 秒）。任一 App 健康檢查失敗或逾 15 秒，整組即停接遠端請求，每筆操作仍獨立驗證。連續觀察到同一版本 20 秒才可接手。最後成功續約距今達 10 秒、讀取或更新失敗就停止跨機接單。送往 GitHub 前重查 holder。租約控制新請求，無法中止已送出的操作。
- 兩端各有固定 Tailnet IP，對通過來源檢查的 client 用 TLS 1.3 探測回報整組的 primary／standby。client 按設定清單從頭探測（TCP 連線 3 秒，Probe 單次讀取 10 秒），另開新連線送一次操作。原主恢復不搶回有效租約。只有本機 socket 跳過租約。選定的 App 不可簽署時不會換成另一個別名。
- 失去其中一台的路由但它仍能續租時，受影響 client 會停止操作。兩台都無法連 API 時僅有本機路徑可用。隔離測試將租期縮成 4 秒。

## 版本與設定

1. 確認審查過的 commit、各平台 release SHA-256、測試紀錄和回退負責人。記錄舊 launcher 的絕對路徑、參數、版本、Grants 版本和啟動設定。先在新目錄安裝，避免更動個人 PATH、shell 初始化、現有 LaunchAgent 或 Pod 全域環境。
2. 將 [App 清單](apps.example.json) 的示例換成既有公開 App 身分。由同一份檔案發布到兩台 Mac，`shasum -a 256 apps.json` 的小寫摘要填入兩份 Broker 與所有 client 的 `mapping`。client 不持有清單。每次更新需同步換版，摘要不同會被拒絕。將兩機 `lease.node` 分別填為各自 `identity.json` 的 `node`，便於辨識持有人。各 Mac 的 [broker 設定](broker.example.json) 指向自己的絕對路徑、IP、TLS 憑證與私鑰。每台使用不同伺服器金鑰，SAN 須包含對應的 Tailnet IPv4。client 只持有專用公開 CA。[Mac](mac.example.json) 使用本機 socket，[Pod](pod.example.json) 使用遠端清單。Mac 需要跨機時明確改用遠端版設定，避免在本機失敗時自動轉投。
3. macOS 使用獨立 Rust CLI，按 [Bitwarden 部署契約](BITWARDEN.md)準備相同 App 與不同機器帳號。確認 SDK 來源、每個 App 公鑰指紋、兩機帳號與部署端的授權歸屬，先在隔離環境驗證。不要搬動既有安裝或其金鑰。
4. Broker 只用受信任的服務帳號啟動。設定和憑證目錄 0700、檔案 0600，路徑的祖先不可由 worker 寫入。run 目錄由該帳號持有且 0700，socket 為 0600。Git 暫存目錄需可執行，Mac 指向核准外接碟。官方 git、gh、tailscale 用絕對路徑。檢查 `/var/empty/gh-broker-blank` 不存在。勿把使用者提供的設定當成服務設定。
5. 合併[最小 Grants 範例](tailnet.example.json)前先取得兩台 Mac 實際 Orca 管理埠，將測試用 9000 替換為所有實際埠。確認 worker Pod 有獨立 Tailscale 節點身分，`tailscale whois --json IP:PORT` 會回報預期 `Node.Tags`。Broker 只為這個子程序指定 `TAILSCALE_BE_CLI=1`。請在與部署相同的精簡環境檢查 CLI 退出碼、JSON 與標籤，並用受限節點做 TLS 探測。若 CLI 回報 GUI 提示、回傳非零或來源只剩共享閘道，停止。依 [Tailscale Grants 合併規則](https://tailscale.com/docs/reference/syntax/grants) 檢查完整 policy 內其他 tag、ACL、萬用網段、subnet router、SSH 及其他通道。只有核准 tag 到兩台 Mac 的指定 Broker TCP 埠可達。不得配置 Pod 可用的 Mac SSH、Orca 配對或雙向控制。先在測試 tailnet 跑完整 policy 內建測試，再由管理者核准套用。移除授權時也要移除 tag，兩台皆確認。

## 打包與部署檢查

- 執行 `tests/check-mac "$scratch"` 驗證本機 CLI。發布下載版另行審核簽章與公證，不調整系統安全設定。
- TLS 私鑰與 Lease token 限本人或 root 持有的私有一般檔案，拒絕 symlink。確認服務時段兩機不會自動休眠，且重啟時部署端能重新提供各自的 Bitwarden 授權。
- Pod 不可直接指向 ConfigMap 的 symlink。用 init container 將非機密設定複製為受管一般檔案，交由 root 或 worker 持有、禁止其他人寫入，掛載唯讀並以 rollout 更新。預設 stage 由執行 worker 的 UID 做。容器建置期間可由 root 使用 `deploy/stage --shared "$binary" "$version"`，僅將無機密的執行檔與目錄開放 0755，所有上層路徑需允許 worker 穿越。

## 預演與切換

以下 `version` 是尚不存在的版本目錄，`binary` 是本機目標平台的已核准 release，`settings` 是受保護的設定路徑。每台各跑一次 stage。兩台都先設 `verify: true`，對照 repo 和命令清單，由部署端以[專用啟動管道](BITWARDEN.md#啟動契約)啟動 `$version/gh-broker` 並記錄 PID。

```sh
deploy/stage "$binary" "$version"
```

1. 確認所有別名共用一台記錄 `role=primary`，另一台仍可在本機呼叫 `"$version/worker" "$settings/mac.json" mare gh pr list -R "$repo"`。針對兩台分別確認證書鏈、IP SAN、GitHub App、安裝身分和撤銷紀錄。
2. 以已核准的測試 Pod 同時啟動兩個 worker。下面只查唯讀。各個 PID、alias、對應 slug、repo 和 `revoked=401` 都要對得上。只保留私有稽核紀錄，不保存權杖、JWT、環境清單或私鑰。

```sh
"$version/worker" "$settings/pod.json" michiru gh api "repos/$repo" --jq .full_name & first=$!
"$version/worker" "$settings/pod.json" mare gh pr list -R "$repo" & second=$!
wait "$first" && wait "$second"
"$version/worker" "$settings/pod.json" mare git ls-remote "https://github.com/$repo.git" HEAD
```

3. 使用核准測試庫及全新 ref，先查無此 ref，再做原生 `git push --dry-run --porcelain origin HEAD:refs/heads/<test-ref>`。再次以 `git ls-remote --exit-code origin refs/heads/<test-ref>` 取得狀態 2。預演期間不得 push 實寫、開 PR、合併或觸發工作流程。
4. 由核准與撤權兩種測試 Pod 分別檢查兩台的 Broker、SSH 及實際 Orca 管理埠。撤權前僅 Broker 可達，撤權後兩端皆不可接新請求。記錄完整 Grants 測試結果，禁止以單純的連線逾時推定 policy 正確。
5. 僅在另行核准的維護窗口排空所有操作並讓測試主機離線，等候租期與健康檢查。重新執行以上唯讀和 dry-run，確認相同 App、獨立權杖與撤銷。原主回復後確認 standby 本機請求可用。若中斷時可能有寫入先查回。
6. 每一步通過並取得寫入授權後，才逐台重啟套用核定命令與 `verify: false`。僅在受管 launcher 將新 worker 的 exec 改為 `"$version/worker" "$settings/pod.json" "$alias" "$worker_program" "$@"`。既有 worker 正常結束前保留舊版。確認個人 shell 的 `command -v git`、`command -v gh` 和登入均未改動。

## 回退與不明結果

App 不符、重複 primary、撤銷未確認、邊界異常、非預期 Git 差異或啟動失敗均停止切換。先凍結寫入、撤下候選入口，依事前保存的版本和參數將**新派工**指回原 launcher。收回候選 Grants，保留 SSH／Orca 拒絕規則。不要以整份舊 policy 覆蓋同期其他異動。

讓已受理請求完成並核對撤銷，再停止兩個候選程序。回收專用 Lease 身分，確認沒有持有人續租後再依維運流程撤掉測試資源。保留版本及去識別日誌。以舊路徑跑已知唯讀驗收和個人入口檢查，記錄差異。執行中斷、exit 77 或撤銷未確認時，依遠端 refs、PR 編號、留言或 Actions 狀態核實，無法確認就交由 owner 判定。不得重跑整批命令或自動重送寫入。可用的隔離重啟與回退基線為 `tests/check-rust`，它不接觸正式服務。
