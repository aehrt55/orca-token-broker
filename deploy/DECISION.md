# 兩台 Mac 的選主與人工換證

先從[自備 EKS](EKS.md)或組織核准的 IaC 匯出部署資料，擇一使用。兩機各有自己的 Roles Anywhere 身分，所有 App 共用一筆 Kubernetes Lease。AWS session 與 EKS token 由短程式定期換發。機器葉憑證由人員簽發與更新。無自動發證服務。

## 檔案界線

- 同一份 `target.json` 原檔交給兩機。欄位為 `cluster, region, account, url, ca, namespace, lease_name`，其中 `ca` 是 DescribeCluster 的 base64 PEM。維運者另路比對 SHA-256。`lease_name` 固定為 `broker-leader`。App 清單另以 mapping 摘要核對。每機只收自己的 `identity.json`，欄位為 `node, subject, group, role, anchor, profile`。後三項是公開 ARN。
- [broker.json](broker.example.json) 的 `lease` 只填 `target` 絕對路徑、本機 `node` 及 `token` 絕對路徑（檔名固定 `lease-token`）。每台獨立私有目錄 `private` 放 `identity.json`、本機 `machine.key`、經核對的該機專用簽發 CA 公開檔 `issuer.pem`。此處的 CA 和金鑰與 GitHub App、EKS API CA、Broker TLS 相互獨立。兩機不共用私鑰。目錄為服務帳號所有且 0700，檔案 0600，使用絕對路徑，禁止 symlink。不要放在同步目錄、版控、worker 或終端記錄中。
- 以下從發行目錄執行。`broker`、`private`、`candidate` 由維運者給定，候選檔須位於受保護路徑。`--aws`、`--openssl`、`--helper` 可替換為各機受信任的 AWS CLI v2、OpenSSL 3+、[AWS signing helper](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html) 絕對路徑。同步更新排程參數。禁用 shell 追蹤及 AWS debug。

## 首次啟用

新機啟用會從本機 `signers` 逐一核對舊 `gh-broker-<alias>` 的 get 和 update 均已拒絕，包含只有一個舊別名仍可寫入的情形。已從設定移除的舊別名須由維運依遷移前清單另查。群組租約與授權不依別名建立。

1. 以一次性、限該叢集 `eks:DescribeCluster` 的操作者授權執行 `preflight`。核對 ACTIVE、叢集名、帳號與區域組成的 ARN、endpoint、CA。成功後保存在地 `checked` 摘要。共用設定任一位元或機名變更即須重驗。此檢查不會建立授權。結束操作者工作階段，勿將個人 profile、憑證或管理員環境交給 Broker 或排程。

```sh
python3 -IB deploy/refresh-lease.py preflight "$broker"
```

2. 由服務帳號在本機建立私鑰和 CSR。只有首次或另建新金鑰目錄才產生 key。簽發人須獨立核實機器和指紋，只准對應的唯一 CN。以該機專用的外部 CA 直接簽署單張 SHA-256 葉憑證，含 `CA:FALSE`、digitalSignature、clientAuth、SKI 和 AKI。簽發端只收 CSR，CA 私鑰不交給 Mac。建議發行期超過 30 天並記錄到期日。

```sh
set -eu
umask 077
test ! -e "$private/machine.key"
openssl genrsa -out "$private/machine.key" 3072
cn=$(jq -er .subject "$private/identity.json")
openssl req -new -sha256 -key "$private/machine.key" -subj "/CN=$cn" -out "$private/request.csr"
```

3. 核對交回的候選 PEM 指紋及有效期。`activate` 用私有暫存副本檢查簽發鏈、有效期、非 CA、精確 CN 與金鑰，先用候選申請 900 秒 session、[EKS token](https://docs.aws.amazon.com/cli/latest/reference/eks/get-token.html)，再經指定 CA 驗證 SelfSubjectReview 的角色、群組與該 Lease 的 GET，並檢查[最小權限](EKS.md#驗收與撤回)。驗證成功才依序原子替換葉憑證與 token。兩檔各自原子更新，如在兩次 rename 之間中斷，先核對現行葉憑證並重跑 `refresh`。舊 token 仍有自己的時限。

```sh
python3 -IB deploy/refresh-lease.py activate "$broker" "$candidate"
python3 -IB deploy/refresh-lease.py check "$broker"
python3 -IB deploy/refresh-lease.py refresh "$broker"
```

4. 依[範例 LaunchAgent](refresh.example.plist)換成自己的 label、絕對路徑，預建 0600 的 `refresh.log`，用 `plutil -lint` 檢查。由該服務帳號 `launchctl bootstrap "gui/$(id -u)" "$plist"`。登入後立即執行，每 300 秒重跑一次。確認 `launchctl print "gui/$(id -u)/$label"` 的結果與私有 token 檔時間更新。勿輸出 token。`refresh` 只用本機葉憑證，子程序不承接 AWS 個人身分。維運監控須對失敗、檔案逾兩輪未更新及 `WARNING` 告警。剩餘 30 天起，每次刷新警告並每日嘗試一次桌面提醒。無 GUI 時依靠監控，`check` 可離線重跑，將到期或無效均回非零。兩機需保持登入、解鎖及可用。
5. 確認兩台摘要一致後依[驗收與切換](OPERATIONS.md)啟動。Broker 每次請求重讀 token，拒絕目標或機名摘要不合的檔案。摘要用於防止誤配，檔案仍須由部署者保護。舊版未綁定的 token 無法沿用。失去 API 時停止跨機服務，本機 socket 保留。

## 更新、撤權與回退

- 先更新 standby，保留舊葉的受保護副本。沿用未受損的本機金鑰重做 CSR，重跑 `activate`、`check` 和 `refresh`，觀察兩輪再更新另一台。失敗時驗證舊檔未變。若已切換且舊葉仍有效、可信、未撤銷，用其副本重跑 `activate`。如換金鑰，改用新的整套私有目錄，停該機排程及 Broker 後才換本機設定並重驗。不可直接覆寫線上 key。
- 撤權時先排空該機，停止 Broker 並 `launchctl bootout "gui/$(id -u)" "$plist"`。由部署擁有者撤該機 RoleBinding、Access Entry、profile，必要時撤信任錨，確認 API 拒絕該身分。清除私有 token、葉、key 和舊副本。葉到期或停用 profile 只阻止新 session，已簽發的 STS、EKS token 及 GitHub 安裝權杖各有獨立期限，須分開查回。GitHub 操作仍需撤銷後確認 401。
- 換叢集或 namespace 前先凍結入口、排空並停止兩機與排程，確定舊目標不再續租。更換部署資料、預檢、啟用並重啟雙機。不可讓兩套選主任務同時接單。回退亦重驗舊目標並取新 token。寫入回執不明先查回，禁止自動重送。

可由同一受管 PKI 分別提供兩個專用中繼 CA。每台只信任直接簽署該機的單一 CA，單張公開 PEM 須與該機註冊的錨和另路核對的摘要一致。不得將共用根或多張鏈交給 refresh。使用 [Roles Anywhere 支援的中繼錨](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/getting-started.html)，並以 [OpenSSL 的部分鏈驗證](https://docs.openssl.org/3.0/man1/openssl-verification-options/) 固定鏈終點。鎖定簽發方、檢查撤銷與保管政策仍由部署方負責。
