# Broker 選主 Chart

`oci://ghcr.io/aehrt55/orca-token-broker/gh-broker-election`，固定版 `0.2.0`。可從 [chart 原始碼](../charts/gh-broker-election) 做離線驗證。不需要其他倉庫。

## 使用者安裝

請先依[自備 EKS 指南](EKS.md)準備專用 namespace、兩台 Mac 的身分及臨時操作用 kubeconfig。確認目前端點及 CA 符合目標。此標籤只發行 chart，請搭配支援群組選主的 CLI 和新版設定產生器，勿用舊版工具。以新版 `render-eks.py` 產生的 `$out/election.values.json` 只含 EKS 已映射的專用群組 `groups`。namespace 只從 Helm `--namespace` 取得。每個 namespace 限一套選主資源，確認沒有同名 Lease、Role、RoleBinding 或其他管理者再安裝。

```bash
chart=oci://ghcr.io/aehrt55/orca-token-broker/gh-broker-election
version=0.2.0
release=gh-broker-election
ns=$(jq -er .namespace "$out/target.json")
values="$out/election.values.json"
helm pull "$chart" --version "$version" --destination "$out"
# 比對上一步的 Digest 與發布紀錄中的 OCI manifest digest。
helm template "$release" "$chart" --version "$version" -n "$ns" -f "$values"
helm install "$release" "$chart" --version "$version" -n "$ns" -f "$values"
helm status "$release" -n "$ns"
kubectl -n "$ns" get leases,roles,rolebindings
kubectl -n "$ns" get role gh-broker-election -o json | jq '.rules'
```

若要消除版本標籤變動的風險，可直接用 `"$chart@$digest"` 取代 `"$chart" --version "$version"`。`digest` 須為已核對的 OCI manifest digest。不要用壓縮檔的 SHA-256 代替。參考 [Helm OCI 指南](https://helm.sh/docs/topics/registries/)。

- 預設只有 `broker-leader` Lease 和未綁定 Role。實際安裝必須傳入自己的完整 values。全組只用這一筆，新增 App 不變更選主資源。一個 namespaced Role 只准 `coordination.k8s.io/leases` 中指定物件的 get、update。每個授權群組一筆同名 RoleBinding。群組必須是專用 `gh-broker-…` 名稱，最多兩個，可為空以撤回全部。啟用後逐機依 `activate` 驗證實際允許及拒絕。
- Chart 不建立 namespace、ServiceAccount、Secret、Pod、controller、IAM、Roles Anywhere 或 Access Entry，不接觸 Mac、GitHub、Tailscale 設定或金鑰。Helm 自身會保留 release 記錄，請勿將任何憑證放入 values。Mac 與 Worker 配置見[人工換證](DECISION.md)與[網路和接手驗收](OPERATIONS.md)。
- 單機撤權時先停該機與換發，從完整 values 移除其群組，執行 `helm upgrade "$release" "$chart" --version "$version" -n "$ns" --reset-values -f "$values"`，核對舊綁定消失，再撤雲端身分。切勿用舊 values 或舊 release 直接回滾已撤除的權限。勿使用強制取代或接管。其他管理者已建立同名物件時立即停止，不匯入也不刪除。
- 升級前後核對 Lease UID 和續租。Chart 從不提供 `spec`，由 Broker 維護 holder、時長及時間戳。`helm.sh/resource-policy: keep` 用來[保留移除的物件](https://helm.sh/docs/howto/charts_tips_and_tricks/#tell-helm-not-to-uninstall-a-resource)。執行 `helm uninstall "$release" -n "$ns"` 後需查回殘留的 Lease，這些物件可能已脫離 Helm 管理。完整撤回要先停兩機並撤權，確認不再續租後才逐一清理保留物件，最後檢查專用 namespace 是否可刪。刪 namespace 會連同保留物件一起刪除。

## 從 0.1.0 遷移與復原

0.2.0 只適用於群組選主版本。舊版的 `aliases` values 會被拒絕。不要讓兩版同時續租。先確認 namespace、release、既有 Lease UID 及授權歸屬，保留舊版 chart、非秘密設定與核准群組清單。遇到來源不明的同名物件即停止。

1. 凍結新派工，等在途請求結束並查回撤銷。停止兩台 Broker 與換發，確認資源版本超過一個租期不再變化。用舊版 chart 保留舊 aliases 並傳入空 groups，查回兩機對舊 Lease 均無寫權。
2. 以同一 release、`--reset-values` 和 `{"groups":[]}` 升級。查回 `broker-leader` 及既有 Lease UID 和 spec，舊物件因 keep 保留。禁止清空 holder 或強制接管。再以 0.2.0 套用已核准的兩個群組，逐機確認只可 get/update `broker-leader`，舊 Lease 仍拒絕。
3. 兩機換用完整的新版 target，`lease_name` 固定為 `broker-leader`，移除 `aliases`。重新核對摘要與短效授權，兩台 App 對應及 client 必須同版。新 client 使用 `group-probe`，不接受舊探測協議。逐一啟動後驗整組接手，才恢復派工。新增 App 只改兩台 App、簽署設定與 client 對應摘要。
4. 復原也要先排空、停止兩台、確認停止續租。以新版空 groups 撤權後，用原 chart 的原 aliases 和空 groups 回切，逐筆核實保留物件的 UID 與來源，再恢復仍有效的群組、舊 target、雙機和 client。重驗換發及互斥後才開放。若升降版出現衝突，保留所有 Lease 並停在撤權狀態，勿直接重試或強制接管。由 Terraform 管理時全程透過原 root 的計畫與套用完成，不另跑 Helm 修改資源。

## 維護者發布

1. 由審查者核准 chart 及[發布 workflow](../.github/workflows/chart-release.yml)，合併到工具 repo。每個正式版本只發布一次。先跑下列離線檢查。需要 Python 3.11+、Helm 4、Mike Farah yq 4，`scratch` 為自備可寫、可執行的絕對目錄，封裝目錄須未建立。測試兩組 namespace 及機器群組，核對權限和撤回一台時的 Lease 模板。

```bash
python3 -IB tests/chart.py "$scratch"
deploy/package-chart "$scratch/chart-0.2.0" gh-broker-election-v0.2.0
tar tzf "$scratch/chart-0.2.0/gh-broker-election-0.2.0.tgz"
```

2. 核對 `Chart.yaml` 穩定 SemVer 與尚未使用的 tag。首次從核准 commit 建立並發布正式 GitHub Release `gh-broker-election-v0.2.0`。只建立 tag、草稿、預發版或推送分支都不會執行發布工作。workflow 只使用 `GITHUB_TOKEN` 的 `contents: read`、`packages: write`。封裝白名單為 `Chart.yaml`、`values.yaml`、`values.schema.json`、`templates/election.yaml`。記下 push 印出的完整 `Digest: sha256:…`。回執不明先查 package，不重送或覆蓋既有版本。
3. GitHub 帳號的 Packages 開啟 `orca-token-broker/gh-broker-election`，核對來源 repo、版本及 digest。新 package 可能預設私有。由有權限的擁有者到 Package settings → Danger Zone → Change visibility，選 Public 並按介面確認。公開是不可逆的可見性變更，只對這個 chart 操作。遇到權限限制或未連結時先檢查 package 的 Actions access 與組織政策，不改用個人 token。參考 [GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) 和 [GitHub package 可見性](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)。
4. 首發公開後，在備妥 Docker 本機 daemon、kind、kubectl、Helm 4、yq 4 的隔離主機執行。若 Docker 使用非預設 socket，先設定 `DOCKER_HOST=unix:///實際路徑`。由操作員把 push 紀錄的完整 manifest digest 填入 `digest`。本步會存取 GHCR 和建立短暫的本機 Kubernetes 叢集。

```bash
python3 -IB tests/chart.py "$scratch" --published-digest "$digest"
```

腳本只帶入必要工具和本機 Docker socket，在新目錄設定 HOME、KUBECONFIG、Docker、Helm registry 與 cache，不繼承登入狀態或 credential helpers。先以 chart 的固定版號匿名 pull 並比對 digest，再對同一 GHCR digest 執行真正的 `helm install`，不安裝本地封裝。檢查 Role、群組、Lease，寫入合成持有人後升級撤回一機，核對 UID 與完整 spec 不變。卸載並確認只剩預期的 Lease，最後刪專用 kind 叢集、查回並移除暫存目錄。Docker 可能保留 kind node image 快取。若中途被強制終止，先用 `kind get clusters` 查回該次測試的唯一名稱，僅清理該叢集。匿名驗收通過後才將版本提供給部署者。
