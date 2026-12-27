# Rust 版 GitHub App Broker

這是獨立建置的候選版。現有 Swift、Mac 入口與 EKS v2 可並存。Linux worker 安裝方式見[套件下載與驗證](deploy/LINUX.md)。自備 EKS 可依[部署指南](deploy/EKS.md)準備選主與授權，用[Helm Chart](deploy/CHART.md)安裝選主資源，再依[兩機操作手冊](deploy/DECISION.md)設定短效身分及人工換證。先做隔離驗收，再評估[切換與回退](deploy/OPERATIONS.md)。本機 Rust CLI 由[部署端提供 Bitwarden 授權](deploy/BITWARDEN.md)，不需要 Apple Development 身分、描述檔、entitlement 或 App 包裝。公開下載版本的簽章及公證屬獨立發行工作，本機建置成功不能證明下載版可通過發行評估。

## 可重跑的驗證

從本倉庫根目錄執行。用 Rust 1.100.1、rustfmt、Clippy、Python 3.11+、OpenSSL 3 或 4、官方 Git 2.31+（含 `git http-backend`）和 gh。Mac 使用 `/usr/bin/git`、`/opt/homebrew/bin/gh`。Linux 測試使用 `/usr/bin/git`、`/usr/bin/gh`。可用 `LAB_GIT` 與 `LAB_GH` 指定本機測試用的官方絕對路徑。`scratch` 要是可寫、可執行且路徑夠短的既有目錄，讓 Unix socket 連檔名不超過 103 bytes。可用自備外接碟，在下方填入實際路徑。不要對正式 Broker 送測試請求。

```sh
scratch=/absolute/short/scratch
cargo build --release --locked --target aarch64-apple-darwin
tests/check-rust "$scratch"
```

完整跨平台重跑需要 arm64 Docker、Zig 0.14.1（在 PATH 或設 `ZIG_BIN`）與 Rust Linux 標準函式庫。Docker build 只讀 Dockerfile。測試會用 `--network none` 和記憶體檔案系統，結束即刪除容器。測試映像留給下次重跑，確認不再使用時可刪除。

```sh
rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl
docker build -t gh-broker-lab - < tests/Lab.Dockerfile
tests/check-rust "$scratch" gh-broker-lab
tests/musl-build "$PWD/target"
file target/*/release/gh-broker
shasum -a 256 target/*/release/gh-broker
```

`tests/check-rust` 跑格式、兩種編譯選項的 Clippy 和單元測試，獨立 EKS 設定渲染、部署錯配拒絕、真實測試 CA 葉憑證更新與模擬 EKS 授權輪替，以及 `tests/rust_lab.py`。Mac 額外跑 `tests/check-mac`，核對原生 release 的連結器 ad hoc 簽章、無 Team 和 entitlement、未連結鑰匙圈橋接，以及部署管道的格式與拒絕行為。加上映像名稱會另外跑完整 Linux arm64 整合測試，再由同一個斷網容器的兩個 worker 經加密通道連 Mac 測試程序。`tests/pod_lab.py` 僅將 TLS 位元組送往兩個指定的測試埠。這個容器只取得測試 client、公開 CA 和測試腳本，沒有 App 檔案或 Lease 認證。

- `lab` 編譯選項只允許 loopback，使用臨時 DER、TLS 測試證書、模擬 whois、GitHub API、Lease 以及可觀測 argv 和二進位串流的 gh 替身。OpenSSL 驗證真正的 RS256 簽章。另用合成 SDK 測試明確綁定、異常資料、逾時、單一 App 異常時的整組接手與逐次撤銷，不必安裝或登入 Bitwarden。官方 gh 執行版本檢查，官方 Git 與本機 bare repo 透過 smart HTTP 操作。所有 push 都只到該 bare repo。
- 涵蓋模式優先序、同一 Pod 多 App 並行、錯誤別名和對應、命令與 repo 拒絕、PR 本文、退出碼 42、權限錯誤、偽造輸出含權杖、暫時撤銷失敗後的 401 和持續撤銷失敗。測試包含原生 SHA、上游、多 ref、淺 clone、dry-run、gzip 和大小限制。
- 驗證延遲 bind、暫時 accept 錯誤、慢速 GitHub 健康檢查期間續租、超過 6 秒的 Probe、保留全域身分的 pull 合併、standby Unix socket、失去簽章、撤銷 Pod tag、Lease 失聯、測試 primary 終止與恢復、寫入回執中斷。網路測試核對隔離 Grants 範例與應用層拒絕。正式 Tailnet 的合併規則、實際 SSH／Orca 可達性、Bitwarden 帳號歸屬和 GitHub 授權另有上線前檢查。
- **只部署不含 `lab` 的 release。** macOS Broker 的 `signers` 必填，每個別名明確對應 Bitwarden。正常 Linux 建置只支援 client。兩種建置都不讀 Orca 狀態。

## 呼叫方式

`GH_BROKER_CONFIG` 指向絕對路徑的 JSON 檔案，持有人須為自己或 root，拒絕群組及其他使用者可寫、symlink 和未知欄位。設定目錄、二進位與所有參照檔案均須受部署者保護。明確 `broker` 或 `client` 優先於 `GH_BROKER_MODE`。Mode 不選 App。`gh-broker broker whoami` 沒有實作，查 GitHub 權限用單庫唯讀請求。 Broker 由部署端按[啟動契約](deploy/BITWARDEN.md#啟動契約)啟動，每次以獨立 stdin 管道交付一次機器授權。以下 client 命令維持原有串流。

```sh
GH_BROKER_CONFIG="$settings/pod.json" GH_BROKER_APP=mare \
  "$version/gh-broker" client gh pr list -R example/demo
"$version/worker" "$settings/mac.json" michiru gh api repos/example/demo
"$version/worker" "$settings/pod.json" mare git ls-remote https://github.com/example/demo.git HEAD
```

`deploy/stage` 只建立新的版本目錄。`worker` 是每次啟動程序的入口。它清掉繼承的個人 GitHub 權杖，設定指定的別名、client、設定路徑與該版本的 PATH，最後 exec worker。子程序繼承。禁止將別名設成 Pod 預設值或寫進共用 shell、工作區。個人 shell 繼續使用原登入與 PATH。

## 命令與資料範圍

| 路徑 | 處理方式 |
| --- | --- |
| 本機 Git | 直接執行設定的官方 Git，保留本機作者及工作樹。關閉隱式網路傳輸和 lazy fetch。 |
| clone、ls-remote、fetch、pull、push | client 在私有暫存目錄提供同一 Rust 執行檔的 `git-remote-https` 入口。只有內層官方 remote-http 連一次性 loopback 服務。會話隨機值透過 Git `--config-env` 傳入本機專用 HTTP header，不放在 URL 或 argv。pull 的外層保留使用者全域作者與合併偏好，內層不讀全域設定或使用者 HOME。HTTPS 或 GitHub SSH 樣式的遠端均經 Broker 到固定的 GitHub HTTPS。Git 自行處理 pack、refs、lease、upstream 與輸出。 |
| gh | `--version`、根層 help 在 client 使用隔離設定。其他已核准操作由 Broker 在 `/` 執行絕對路徑的官方 gh，僅傳入乾淨環境、`GH_REPO` 和本次 `GH_TOKEN`。程式依原 argv 執行，回傳獨立 stdout、stderr 和退出碼。 |
| 檔案與 stdin | `--body-file`、`-F`（PR／issue 本文）和 API `--input` 的檔案由 client 讀取並改成 `-`。原本的 `-` 直接傳 stdin。secret／variable set 使用 stdin。Broker 不接受 worker 指定的 Mac 檔案路徑。 |
| 政策 | `repos` 可為小寫完整 repo 清單，或明確指定 `"installation"` 跟隨所選 App 的安裝範圍。空清單拒絕所有 repo。`commands` 依操作核准，`local_commands` 只覆寫本機 Unix socket。預設拒絕。`verify: true` 允許原生推送廣告查詢，拒絕 receive-pack POST 和所有要求寫入權限的 gh 操作。未指定基底、分支或 ref 規則。 |

[命令解析與權限](src/policy.rs) 以已部署 EKS v2 的 `git.read`、`git.push`、`gh.repo.view`、`gh.pr.list/view/diff/checks/create` 和單庫讀取 `gh.api` 為基線。PR create 需先推送並明示 `--head` 或 `-H`。Mac 其他操作可依部署逐項打開，例如 `gh.pr.comment`、`gh.pr.review`、`gh.pr.merge`、`gh.issue.list`、`gh.run.view`、`gh.workflow.run`、`gh.secret.set`。額外 API 讀取與寫入分別使用 `gh.api.extended`、`gh.api.write.<resource>`，後者依 [Broker 範例](deploy/broker.example.json) 逐一核准。舊的 `gh.api.write` 不授權任何寫入。workflow 檔案的 API PUT 另用 `gh.api.write.workflows`，路徑與方法也須通過檢查。修改 Actions workflow 的 push 需部署另開 `git.push.workflows` 並在該次呼叫設定 `ORCA_GH_WORKFLOWS=1` 或 `MARX_GH_WORKFLOWS=1`。

請使用明確的 repo、PR 編號或 GitHub PR URL。沒有顯式 repo 時，client 取 origin。Broker 不會複製 checkout。需要工作樹的自動推斷、互動編輯、外掛、gh-stack、gh auth、LFS、遞迴 submodule 和跨庫操作不在這條路徑。既有專用流程保留原入口。stdin、Git request 與解壓後資料各限 32 MiB，回覆總限 64 MiB，argv 等標頭限 128 KiB。回覆在撤銷查驗後一次送出。單次 gh 限 180 秒，無即時互動。Broker 拒絕或無法確認成功時回 77，Git 會自行解讀 transport 錯誤並回傳原生狀態。

## 信任範圍

Broker 依實際請求重新推導單庫權限，以 ring 產生短效 RS256 JWT，核對 App、安裝、帳號與停權狀態。向 [GitHub 安裝權杖 API](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) 要求單庫、指定權限，查回權限、期限與唯一 repo。Git 只轉送四種固定 smart HTTP 路徑，禁重新導向。權杖只進 Broker 的 GitHub HTTPS 請求或該次官方 gh。輸出若含該權杖或其 Basic 認證字串即拒絕。每次取得權杖都會嘗試[撤銷](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)，包含權限錯誤和子程序失敗。只有撤銷步驟可重試，最多三輪 DELETE 與 GET，每個請求逾時 3 秒，輪間等待 400 毫秒。只有 GET 確認 401 後方可回傳結果。發證與原操作都不重送。

受信任的服務帳號、部署檔案與官方二進位是前提。同一 UID 的惡意程序、工作樹 hook 或保管 Mac 遭接管，均超出這層保護。被核准的 Pod 可選清單中任一 App。切斷網路不會撤回已受理的動作。服務被強制終止或 GitHub 發證時回應丟失，可能留下尚未過期的權杖。遇到不明寫入一律先查回。

## 依 App 安裝範圍選擇 repo

在兩台 Mac 的 Broker 設定使用相同政策。Pod 無此選項。

- 原有 `"repos": ["example/demo"]` 只准列出的 repo，`"repos": []` 不准任何 repo。
- 選擇 `"repos": "installation"` 時，只接受已設定 owner 的 repo。兩種格式互斥。省略欄位、`null`、`"*"` 或 `"all"` 均無效。這個選項也適用於已限制為部分 repo 的安裝。
- Broker 先核對命令、讀寫限制與 owner。每次簽發前，用所選 App 的 JWT [查詢該 repo 的安裝](https://docs.github.com/en/rest/apps/apps#get-a-repository-installation-for-the-authenticated-app)，核對安裝 ID、App、目標帳號、選擇模式及停用狀態。查不到、連線失敗或身分不符都拒絕。健康檢查仍依安裝 ID 執行，不能當作 repo 已獲授權的證據。
- GitHub 安裝若選 All repositories，新增 repo 也會進入範圍。選 Selected repositories 則隨 GitHub 調整。每次都只請求當次 repo 和操作所需的權限，查回實際授權只有該 repo 才執行。簽發後即使範圍查核失敗仍會撤銷，查不到 401 就扣住結果。更改安裝範圍不會中斷已送出的操作。
- 此政策不變更 `commands`、`local_commands`、`verify`、App 別名或 client 協議。兩機需獨立核對政策，apps.json 摘要不含 `repos`。回退前先讓進行中的撤銷完成，改回原清單再重啟測試版本。舊版不接受新字串。

## 分離工作樹與網路容器

部署控制端可以為每個任務固定 App、mapping 和命令，將工作樹內 client 的 Unix socket 請求逐筆送到網路容器。只在受信端設定 `GH_BROKER_CONFIG`、`GH_BROKER_APP` 和逗號分隔的 `GH_BROKER_COMMANDS`，啟動一次 `gh-broker forward`，送一筆 wire 請求並關閉 stdin。stdout 僅有一筆原協議回覆。缺欄、非 userspace、App 或 mapping 不合、命令未允許、額外資料或不明結果均停止。不要直接接收工作方的環境、檔名或可執行命令，不要記錄通道，也不要於失敗後改送另一台。Git 工作樹、檔案和原生 git 留在工作端，Broker 仍個別檢查每次操作。

受信管理端可經原 TLS 連線傳送帶同一 App 及 mapping 的空資料請求，operation 例如 `{"tool":"profile-probe","verify":false,"commands":["git.read","gh.api"]}`。只有遠端、installation 模式、verify 相符、commands 完全相等且全部啟用、local_commands 相同且全關時才回傳群組角色。啟用前對兩端每個 App 核對，不能用一般角色探測取代。此探測不要求 GitHub 簽發，亦不證明某個 repo 的安裝授權。
