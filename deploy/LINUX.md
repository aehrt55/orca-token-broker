# Linux worker 下載與發布

[GitHub Releases](https://github.com/aehrt55/orca-token-broker/releases) 中的 `linux-vX.Y.Z` 只提供 Linux musl client。群組選主必須搭配支援 `group-probe` 的同版 client。以下以 `linux-v0.1.0` 示範下載格式，該版不可用於群組選主，先確認該版已發布、Release 所列 commit 和 tag 都符合核准的完整 SHA。請固定版本，勿從 latest 推斷架構或版本。Helm Chart 另用 `gh-broker-election-vX.Y.Z`。

## 匿名下載

在 Linux 空目錄用 Bash、curl、awk、GNU coreutils、tar 執行。依**目標**平台選架構，跨平台建置時先設 `TARGETARCH=arm64` 或 `TARGETARCH=amd64`。只下載一個套件，核對該檔名對應的 SHA-256 後才解包。與套件同站下載的摘要能檢查傳輸完整性。正式 image 建置請另外從受審紀錄固定預期的摘要。

```bash
set -euo pipefail
tag=linux-v0.1.0
case "${TARGETARCH:-$(uname -m)}" in
  arm64|aarch64) arch=aarch64 ;;
  amd64|x86_64) arch=x86_64 ;;
  *) exit 2 ;;
esac
base="https://github.com/aehrt55/orca-token-broker/releases/download/$tag"
name="gh-broker-linux-$arch"
curl -fsSL --retry 3 -o SHA256SUMS "$base/SHA256SUMS"
curl -fsSL --retry 3 -o "$name.tar.gz" "$base/$name.tar.gz"
awk -v file="$name.tar.gz" 'NF == 2 && $2 == file {print $1 "  " file}' SHA256SUMS | sha256sum --strict -c -
tar -xzf "$name.tar.gz"
```

套件內有 `gh-broker`、[worker](worker)、指向 `../gh-broker` 的 `bin/git` 和 `bin/gh`，以及 `licenses/`，請保留整個目錄。目標 Linux 上可用 `"$name/gh-broker" --help` 確認能啟動。

### 套件內的授權聲明

[收集程式](../tests/linux-notices.py) 以 [cargo tree](https://doc.rust-lang.org/cargo/commands/cargo-tree.html) 和 Cargo.lock 取得對應 musl 目標的正常相依，排除建置、開發與程序巨集。一般相依以套件為單位列出，沒有逐函式判斷連結器移除了哪些程式碼。`licenses/crates.txt` 保留各版本原始授權、巢狀聲明和 ring 的 ISC 署名。`COPYRIGHT-library.html` 由 rustc 提供，涵蓋 Rust 標準庫。

升級工具鏈時請一併核對 [Rust 的 musl 建置版本](https://github.com/rust-lang/rust/blob/1.100.1/src/ci/docker/scripts/musl.sh) 和 [LLVM 子模組](https://github.com/rust-lang/rust/tree/1.100.1/src)，更新 [Linux 執行期聲明](linux-licenses/)。目前收錄 [musl 1.2.5](https://musl.libc.org/releases/musl-1.2.5.tar.gz) 的 COPYRIGHT 與 [libunwind LICENSE.TXT](https://github.com/rust-lang/llvm-project/blob/0a5579eb649d3634a9c30ac873300cc2944fa070/libunwind/LICENSE.TXT)。這些聲明只適用於各自的第三方元件。

## 放進既有 EKS worker image

以已驗證的解包目錄為建置輸入，保留可執行權限與相對符號連結。例如將該目錄改名為 `client` 後放在既有建置 context 中，在 Dockerfile 的目標平台階段加入下列片段。基底需有 `/bin/sh`、`dirname`、官方 Git（含 HTTPS helper）與 GitHub CLI。上層目錄由 root 管理，worker 能讀取和執行。

```dockerfile
COPY --chown=0:0 client/ /opt/gh-broker/linux-v0.1.0/
RUN /opt/gh-broker/linux-v0.1.0/gh-broker --help
```

依 [Pod 範例](pod.example.json) 指向真正的 `/usr/bin/git`、`/usr/bin/gh`，按映像實際安裝路徑調整。使用 worker 可寫且可執行的私有 scratch。依[操作手冊](OPERATIONS.md)唯讀提供受保護的設定一般檔、公開 CA，填入正確 mapping 和兩個 Broker 位址。請勿將 App 私鑰、權杖或 Lease 身分放進 image。

每次啟動時傳入該 worker 的別名及命令，例如下列本機檢查。正式啟動時把 `git --version` 換成 worker 入口與參數。wrapper 會清除繼承的 GitHub 權杖、設定 client 模式並將本版本的 bin 放到子程序 PATH 最前面。不要在 Pod 全域設定 App 別名或更換系統 git、gh。

```sh
version=/opt/gh-broker/linux-v0.1.0
settings=/opt/gh-broker/settings/pod.json
"$version/worker" "$settings" mare git --version
"$version/worker" "$settings" mare gh --version
```

## 維護者重跑與發版

[Linux workflow](../.github/workflows/linux.yml) 在 PR、main 推送及 Linux 版本 tag 上使用 [GitHub 原生 Linux runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)。兩個架構分別跑 [Rust 測試](../RUST.md)、建置不含 lab 的 release，再以 [stage](stage) 封裝並解包檢查 ELF、靜態連結、啟動和兩個 worker 入口。每台對應架構的 Linux 可在 repo 根目錄重跑，需另備 binutils、GNU tar、[Zig 0.14.1](https://ziglang.org/download/index.json) 和 Rust 測試所列工具。

```bash
set -euo pipefail
arch=$(uname -m)
export RUSTUP_TOOLCHAIN=1.100.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --no-self-update --profile minimal --component rustfmt,clippy --target "$arch-unknown-linux-musl"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tests/check-rust "$scratch"
tests/musl-build "$scratch" "$arch"
tests/package-linux "$arch"
sha256sum "dist/gh-broker-linux-$arch.tar.gz"
```

開立以 main 為基底的 PR 即可跑兩個原生架構的 CI。獨立複審與 CI 通過後，請以保留受審 SHA 的方式合併，確認該 commit 已在 main 歷史內。由有權限的維護者對該完整 SHA 建立並推送全新 `linux-vX.Y.Z` tag（輕量或附註皆可）。版號必須與受審 `Cargo.toml` 的 `package.version` 一致。請保護這些 tag，限制建立者並禁止移動及刪除。不要預先建立 Release。僅新 tag 的兩個建置都成功後，發布工作才取得 `contents: write`，核對 main 歷史與遠端 tag，將同次執行的兩個 tar.gz 和 `SHA256SUMS` 一起交給 [gh release create](https://cli.github.com/manual/gh_release_create)。如中斷，先查回 tag、草稿和資產。已發布時勿重送。若有殘留草稿，先由維護者核對並處理。仍缺發布且 tag 未動時，7 天內可重跑失敗的工作，資產過期後改為[重跑整次 workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)（首次執行起 30 天內）。發布後按上方步驟匿名驗收兩種架構。這些檢查不涵蓋實際 Tailnet 或 EKS 授權。
