# Broker 切換與回退演練

以下步驟只供核准窗口使用。現在可以先跑 [離線驗收](../RUST.md)。請保留原啟動器與認證設定，候選版不覆寫舊服務。第一版不讀派工、不保存回執、不提供 whoami，也沒有 Pod 與 App 的對照表。

## 先決定跨機選主方式

先讀[給 Xin 的決策單](DECISION.md)，含替代方案、最小 RBAC 與輪替方式。候選版由兩台 Mac 競爭每個 App 各自的 [Kubernetes Lease](https://kubernetes.io/docs/concepts/architecture/leases/)。**上線前需要 owner 同意 Mac 持有只能讀寫指定 Lease 的短效服務身分，並確認兩台 Mac 都有獨立的 API 網路路徑。** 只有雙機互探時，兩機無法區分對方離線與彼此網路分區。若不接受這個依賴，保留現役，可改評估既有的強一致租約服務，或只由維運者手動切換主機。不可各自推測自己有權寫入。

- 在專用 namespace 一次建立 [空 Lease 與最小 Role](leases.example.yaml)。只將 Role 綁定兩台 Mac 各自的短效身分，透過本機受保護檔案輪替 bearer token。不要給 worker 這個 Role、kubeconfig 或 Lease token。兩機必須指向同一叢集與 namespace。不可把空 Lease 當成定期套用的部署範本。
- 以 [resourceVersion 條件更新](https://kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources) 仲裁。首次通過本機簽章與 GitHub App／installation 驗證且更新成功的程序為 primary。每 5 秒獨立續租及檢查簽章，每 60 秒複驗 GitHub（每次讀取最多 3 秒）。健康結果失敗或逾 15 秒即失效，每筆操作仍獨立驗證。連續觀察到同一版本 20 秒才可接手。最後成功續約距今達 10 秒、讀取或更新失敗就停止跨機接單。送往 GitHub 前重查 holder。租約控制新請求，無法中止已送出的操作。
- 兩端各有固定 Tailnet IP，對通過來源檢查的 client 用 TLS 1.3 探測回報每個別名的 primary／standby。client 按設定清單從頭探測（TCP 連線 3 秒，Probe 單次讀取 10 秒），另開新連線送一次操作。原主恢復不搶回有效租約。只有本機 socket 跳過租約。選定的 App 不可簽署時不會換成另一個別名。
- 失去其中一台的路由但它仍能續租時，受影響 client 會停止操作。兩台都無法連 API 時僅有本機路徑可用。隔離測試將租期縮成 4 秒。

## 版本與設定

1. 確認審查過的 commit、各平台 release SHA-256、測試紀錄和回退負責人。記錄舊 launcher 的絕對路徑、參數、版本、Grants 版本和啟動設定。先在新目錄安裝，避免更動個人 PATH、shell 初始化、現有 LaunchAgent 或 Pod 全域環境。
2. 將 [App 清單](apps.example.json) 的示例換成既有公開 App 身分。由同一份檔案發布到兩台 Mac，`shasum -a 256 apps.json` 的小寫摘要填入兩份 Broker 與所有 client 的 `mapping`。client 不持有清單。每次更新需同步換版，摘要不同會被拒絕。將兩機 `lease.node` 分別填為 `mini`、`air`，便於辨識持有人。各 Mac 的 [broker 設定](broker.example.json) 指向自己的絕對路徑、IP、TLS 憑證與私鑰。每台使用不同伺服器金鑰，SAN 須包含對應的 Tailnet IPv4。client 只持有專用公開 CA。[Mac](mac.example.json) 使用本機 socket，[Pod](pod.example.json) 使用遠端清單。Mac 需要跨機時明確改用遠端版設定，避免在本機失敗時自動轉投。
3. macOS 由原簽署團隊完成 App 包裝、描述檔與正式簽章，核對 `codesign --verify --strict` 和 `codesign -d --entitlements - --xml`。僅保留既有專用 Keychain access group，禁用 get-task-allow。先用隔離身分驗證。正式版沿用 [CloudKey.swift](../src/CloudKey.swift) 的同步、解鎖時可讀 generic password，service 為 `<service_prefix>.signing.v3`，account 為 `<slug>.<id>`。不提供原始私鑰匯出、命令列匯入或 login keychain 自動回退。若只有原本 v2 login 項目，須由本人另行核准既有登錄流程。在此之前拒絕上線。
4. Broker 只用受信任的服務帳號啟動。設定和憑證目錄 0700、檔案 0600，路徑的祖先不可由 worker 寫入。run 目錄由該帳號持有且 0700，socket 為 0600。Git 暫存目錄需可執行，Mac 指向核准外接碟。官方 git、gh、tailscale 用絕對路徑。檢查 `/var/empty/gh-broker-blank` 不存在。勿把使用者提供的設定當成服務設定。
5. 合併[最小 Grants 範例](tailnet.example.json)前先取得兩台 Mac 實際 Orca 管理埠，將測試用 9000 替換為所有實際埠。確認 worker Pod 有獨立 Tailscale 節點身分，`tailscale whois --json IP:PORT` 會回報預期 `Node.Tags`。若來源只剩共享閘道，停止。依 [Tailscale Grants 合併規則](https://tailscale.com/docs/reference/syntax/grants) 檢查完整 policy 內其他 tag、ACL、萬用網段、subnet router、SSH 及其他通道。只有核准 tag 到兩台 Mac 的指定 Broker TCP 埠可達。不得配置 Pod 可用的 Mac SSH、Orca 配對或雙向控制。先在測試 tailnet 跑完整 policy 內建測試，再由管理者核准套用。移除授權時也要移除 tag，兩台皆確認。

## 打包與部署檢查

- 先執行 `tests/check-mac "$scratch"`。核准後才可將以下命令用於正式身分。輸出必須是新路徑。使用原團隊與原 bundle ID，使唯一群組仍為 `TEAM.bundle`，另存版本目錄，以完整執行檔路徑啟動，避免透過 LaunchServices 依 bundle ID 選錯舊版。若團隊不允許同識別碼並存，停止並交由 Xin 決定隔離方式。請核對 [Apple 描述檔](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles) 與 [Data Protection Keychain](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains) 資格、兩機簽章信任、同步及 DER 可解析性，必要的公證另行處理。

```sh
python3 -IB deploy/package-mac.py --team "$team" --bundle "$bundle" \
  --identity "$certificate_sha1" --profile "$profile" "$new_app"
signed_broker="$new_app/Contents/MacOS/gh-broker"
```

- 程式會核對 Apple 信任鏈、簽章 Team、識別碼、三項 entitlement 與設定群組，除錯權限開啟即拒絕啟動。每次讀取核對 service、account、存取群組、同步、解鎖屬性與長度。TLS 私鑰與 Lease token 限本人或 root 持有的私有一般檔案，拒絕 symlink。服務窗口須經維運確認兩機不會自動休眠，且重開機後可解鎖。若失去簽章能力，跨機服務須轉移。
- Pod 不可直接指向 ConfigMap 的 symlink。用 init container 將非機密設定複製為受管一般檔案，交由 root 或 worker 持有、禁止其他人寫入，掛載唯讀並以 rollout 更新。預設 stage 由執行 worker 的 UID 做。容器建置期間可由 root 使用 `deploy/stage --shared "$binary" "$version"`，僅將無機密的執行檔與目錄開放 0755，所有上層路徑需允許 worker 穿越。

## 預演與切換

以下 `version` 是尚不存在的版本目錄，`binary` 是本機目標平台的已核准 release，`settings` 是受保護的設定路徑。每台各跑一次 stage。舊路徑不動。Mac Broker 由核准且具描述檔的 App 內執行檔啟動，`signed_broker` 需指到該執行檔。兩台都先設 `verify: true`，對照 repo 和命令清單。用專屬服務終端啟動並記錄 PID。

```sh
deploy/stage "$binary" "$version"
GH_BROKER_CONFIG="$settings/broker.json" "$signed_broker" broker
```

1. 確認每個別名只有一台記錄 `role=primary`，另一台仍可在本機呼叫 `"$version/worker" "$settings/mac.json" mare gh pr list -R "$repo"`。針對兩台分別確認證書鏈、IP SAN、GitHub App、安裝身分和撤銷紀錄。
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

讓已受理請求完成並核對撤銷，再停止兩個候選程序。回收專用 Lease 身分，確認沒有持有人續租後再依維運流程撤掉測試資源。保留版本、日誌與 Keychain 項目。以舊路徑跑已知唯讀驗收和個人入口檢查，記錄差異。執行中斷、exit 77 或撤銷未確認時，依遠端 refs、PR 編號、留言或 Actions 狀態核實，無法確認就交由 owner 判定。不得重跑整批命令或自動重送寫入。可用的隔離重啟與回退基線為 `tests/check-rust`，它不接觸正式服務。
