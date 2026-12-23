# 給 Xin 的選主決策單 · item 106

**待核准，維持現役。** 目標是每個 App 各自只有一台健康且能簽章的 Mac 接受新跨機操作。備援本機 socket 仍可用。兩台只靠互探時，網路分區和對方關機看起來一樣。若要自動接手，必須有兩邊都信任的仲裁。任何選項都無法撤回已送至 GitHub 的操作，回執不明時須查回，禁止自動重送。

| 方案 | 能否自動接手 | 增加的依賴與失效時行為 |
| --- | --- | --- |
| 候選程式的 Kubernetes Lease | 可，每 App 一個 Lease。先通過簽章與 GitHub 驗證並成功以 resourceVersion 更新者取得角色。 | 兩台 Mac 須獨立連同一 API、持有專用短效身分。每 5 秒競爭或續租，最後續租達 10 秒即失效。備援連續觀察同一版本 20 秒後才競爭。API 故障時跨機停止，保留本機。 |
| 已有受管仲裁 | 可，前提是已有可用的強一致條件更新、租期與查持有人介面，例如[具租約的受管 etcd](https://etcd.io/docs/v3.6/learning/api/)。 | 若兩機已有受管身分及路徑，限制每 App 一個 key 即可，省去 Mac 的 EKS 授權。尚未確認有此服務。需改接介面並重跑失聯、分區、過期和恢復測試。單純 DNS 或健康排序不足。 |
| 手動接手 | 不符合自動接手，需先核准降級。 | 先停止新請求，從外部隔離舊機跨機入口並確認排空，再只開新機，確認可簽章後由 client 新連線。舊機無法隔離時停止切換。須另做單機授權模式與維運演練。 |

**建議** 若已有合用的受管服務，優先比較其授權成本。否則只在下列條件成立後試行 Lease。無法提供獨立 API 路徑或自動輪替時保留現役。持有人仍可續租但 Pod 到它的路由中斷時，備援不會搶租。

### 若選 EKS，核准範圍限於以下項目

1. 管理員一次預建 [兩個 Lease、Role 與各機 RoleBinding](leases.example.yaml)。依 [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)，只給 namespace `broker`、API group `coordination.k8s.io`、resource `leases`、名稱 `gh-broker-michiru` 和 `gh-broker-mare` 的 `get/update`。無 create、patch、list、watch、delete、Secret 或 Pod 權限。勿重新套用空 Lease。兩台皆能修改這兩筆完整物件，須信任兩台並稽核更新者。
2. 兩機各由既有受管身分取得獨立短效 IAM role session，透過兩筆 [EKS STANDARD Access Entry](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html) 分別對應範例群組，無額外 access policy。先查叢集認證模式、實際累加權限與 API CA。不得為此自行切換認證模式。須確認兩機可無人值守續期，不存長效 AWS key。Worker 無此授權，Tailnet 仍只准 Pod 到 Broker。
3. 由每台服務帳號的核准排程在啟動前和每 5 分鐘執行下列管線，使用固定 AWS 環境及絕對路徑。停用命令追蹤，禁止記錄 stdout。依 [ExecCredential](https://docs.aws.amazon.com/cli/latest/reference/eks/get-token.html) 的到期時間驗收，限剩餘超過 5 分鐘且不超過 1 小時。新檔在自有 0700 目錄內以 0600 原子替換，Broker 每次 API 呼叫重讀。任何失敗即告警，檔案逾 5 分鐘未更新須調查。舊檔到期或 API 拒絕即停止跨機授權。

```bash
set -eo pipefail
"$aws" eks get-token --region "$region" --cluster-name "$cluster" --output json --no-cli-pager |
  "$python" -IB "$release/deploy/refresh-lease.py" "$settings/lease-token"
```

回退時先撤入口、排空並停止候選程序和排程。撤銷兩筆綁定與專用雲端身分，清除專用 token。確認無使用者再回收測試資源。未核准時不要執行以上操作。
