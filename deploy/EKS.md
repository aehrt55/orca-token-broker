# 用自己的 EKS 配置雙機 Broker

這條路徑只需要本 repo。若已有 IaC 管理選主資源，直接依[Mac 檔案契約](DECISION.md)交付等效輸出，勿重複建立。先在隔離環境執行 `python3 -IB tests/refresh.py "$scratch"`，它使用合成 CA 與模擬 AWS、EKS，從[公開範例](eks.example.json)驗到雙機人工換證，不建立雲端資源。下列建立或撤除資源的步驟只供已取得授權的部署者執行。

## 環境與輸入

- 一座已有的 AWS 商用分區 EKS、兩台能各自直達叢集 API 與 AWS Roles Anywhere 的 Mac。叢集須支援 [STANDARD Access Entry](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html) 及 SelfSubjectReview／SelfSubjectAccessReview，認證模式為 API 或 API_AND_CONFIG_MAP。沒有合適路徑或授權時先停，不擴 API 公開網段。管理員需要 AWS CLI v2、jq、kubectl、Helm 4、Python 3.11+ 以及受控的 IAM、Roles Anywhere、EKS 和叢集管理授權。換發程序不持有這些授權。
- 維運者為兩機各準備獨立人工 CA 和 [Roles Anywhere trust anchor](https://docs.aws.amazon.com/cli/latest/reference/rolesanywhere/create-trust-anchor.html)，同區同帳號。CA 私鑰離線保管。可由 AWS 控制台以外部憑證包匯入各自 CA 公開 PEM 並啟用。記下 ARN，核對指紋。每個簽發端只簽所屬機器那一個 CN。
- 複製 `deploy/eks.example.json` 到自有受保護目錄作為 `input`，以自己的叢集名稱、區域、12 位帳號、未使用的專屬 namespace、固定的 `lease_name`（`broker-leader`）及兩個機名對應的信任錨 ARN 取代範例。機名用小寫英文字母開頭，可有數字與連字號。角色名 `gh-broker-<cluster>-<node>` 不能與任何既有角色或群組重名。機名最多 31 字元，需以字母或數字結尾。叢集名含大寫、底線或兩者合計超過 53 字元時，以叢集名 SHA-256 前 20 位十六進位取代名稱中的叢集段。以輸出的 subject 為準。`out` 指向不存在的絕對目錄。範例的 AWS 值均為虛構。
- 另備自己的 GitHub Apps 和安裝、核准 repo、兩機 TLS 身分、獨立的 Pod Tailscale tag。按[部署端注入](BITWARDEN.md)為兩台準備各自的唯讀身分，再依[建置說明](../RUST.md)製作 Mac CLI。Linux client 可[下載並驗證套件](LINUX.md)或從原始碼建置。不需要 Orca 派工狀態或特定目錄。

## 產生部署資料

從 repo 根目錄用 Bash 執行。`render-eks.py` 只讀輸入並寫新目錄，不執行 AWS 或 kubectl。先檢視 `target.json` 的帳號、CA、endpoint、`election.values.json` 的別名與群組及兩份 IAM 信任條件。任一輸入錯誤便捨棄該輸出，重新產生。

```bash
set -euo pipefail
umask 077
export AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true AWS_PAGER=""
region=$(jq -er .region "$input")
cluster=$(jq -er .cluster "$input")
ns=$(jq -er .namespace "$input")
test "$(aws sts get-caller-identity --query Account --output text)" = "$(jq -er .account "$input")"
aws eks describe-cluster --name "$cluster" --region "$region" --output json |
  python3 -IB deploy/render-eks.py "$input" "$out"
```

## 一次性建立

先確認名稱與權限無衝突。使用這個叢集的臨時 kubeconfig，避免修改預設 context。建立途中失敗，先查回已建立的項目，勿盲目重送。命令不新增 Access Policy association。每個 profile 只含對應角色，IAM trust 同時檢查來源帳號、信任錨和 [X.509 CN](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html)。

```bash
export KUBECONFIG="$out/operator.kubeconfig"
aws eks update-kubeconfig --region "$region" --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null
test "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" = "$(jq -er .url "$out/target.json")"
kubectl create namespace "$ns"
for node in $(jq -r '.anchors | keys[]' "$input"); do
  record="$out/node-$node.json"
  name=$(jq -er .subject "$record")
  role=$(jq -er .role "$record")
  aws iam create-role --role-name "$name" \
    --assume-role-policy-document "file://$out/node-$node.trust.json" >/dev/null
  aws iam wait role-exists --role-name "$name"
  profile=$(aws rolesanywhere create-profile --region "$region" --enabled \
    --no-accept-role-session-name --name "$name" --role-arns "$role" \
    --duration-seconds 900 --query profile.profileArn --output text)
  jq --arg profile "$profile" '. + {profile: $profile}' "$record" > "$out/$node.identity.json"
  aws eks create-access-entry --region "$region" --cluster-name "$cluster" \
    --type STANDARD --principal-arn "$role" --kubernetes-groups "$name" >/dev/null
done
shasum -a 256 "$out/target.json" "$out/"*.identity.json
```

接著依[Helm 安裝與驗證](CHART.md#使用者安裝)使用同一 kubeconfig、`target.json` 及 `election.values.json` 安裝固定版選主資源。執行一次即可。請勿再次用 kubectl 或其他 IaC 建立同名物件。全組預建一筆 `broker-leader`，勿清空持有人。兩個群組只綁到本 namespace 的一個 Role，只給具名 Lease 的 get 和 update。保護上述輸出與操作紀錄。兩機都只拿 `target.json` 的同一份原檔和各自的 `<node>.identity.json`（本機名稱改為 `identity.json`）。勿傳送管理員 kubeconfig。依[人工發證、預檢與短效換發](DECISION.md)在每機執行，再套用[切換驗收](OPERATIONS.md)的本機設定、部署端授權、網路及 client 步驟。切換其他環境只需換部署輸入並重建相應授權和設定，避免兩組 Lease 同時接單。

## 驗收與撤回

1. `activate` 使用該機臨時身分確認角色與群組，讀取 `broker-leader`，並以 SelfSubjectAccessReview 核對 update 允許，patch、delete、其他 Lease、建立及列舉、Pod 和 Secret 讀取拒絕。另由管理員稽核其他群組與累加權限。觀察兩輪 token 自動換發和實際 Lease 更新。任一機無法獨立執行即停。
2. 使用[Grants 範例](tailnet.example.json)合併到自己的完整 policy，替換示例埠並核對其他規則不額外放行。僅允許獨立授權 Pod 節點連到兩台 Mac 的 Broker TCP 埠。禁用到 Mac 的 SSH、Orca 和其他控制入口。撤掉來源授權後確認兩機均拒絕。Pod 只拿 [client 設定](pod.example.json)、Broker 公開 TLS CA 與 Linux 執行檔。以 [worker](worker) 在同一 Pod 分別注入各自 `GH_BROKER_APP` 並行執行唯讀測試。檢查別名、各自 App、無憑證輸出及每次撤銷後的 401。
3. 由持有管理權的終端執行 `kubectl -n "$ns" get lease` 核對所有別名共用同一主機。停止一台**測試** Broker，待另一台觀察租期後接手，確認新連線與寫入回執不明不重送。恢復原機並觀察超過一租期，核對其維持 standby、本機 socket 可用。詳見[驗收清單](OPERATIONS.md)。
4. 撤回單機時先停該機入口、排空、停止 Broker 與換發，依[Chart 撤權步驟](CHART.md)移除對應群組，查回 RoleBinding 已刪，再移除 EKS Access Entry，停用 profile，查回該群組授權及新 session 已撤除。停用該機專用錨，回收 profile、角色、憑證與金鑰。另一機及 Lease 保留。全部撤回則兩機均完成以上步驟且不再續租後，卸載 Helm release 並查回後清理保留的 Lease，確認 namespace 無其他使用者才刪除。依[回退說明](DECISION.md)查回既有 session 和 GitHub 撤銷，各機回收專用檔案，移除臨時 kubeconfig 與候選網路授權。

## 跨環境離線檢查

在 repo 根目錄用 `python3 -IBS tests/election_matrix.py "$scratch"` 串接 renderer、Helm 與 Mike Farah yq v4。三組範例使用虛擬叢集資料，分別核對區域、叢集、namespace、兩組機器身分、單一具名 Lease 和限定的 Role。額外檢查錯區域、錯 namespace、重複錨、舊租約名稱及舊 aliases 拒絕產出。這些離線結果未驗證雲端有效授權。IAM role 名稱由 cluster 和 node 衍生，同帳號跨區或跨 namespace 使用相同名稱會撞名，請先查現況，為不同部署選用不同機名，切勿覆寫既有角色。搭配 [userspace 整組檢查](USERSPACE.md)。
