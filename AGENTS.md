# AGENTS.md — ip-x 项目协作指南

本文件记录 `ip-x` 仓库特有的、跨会话必须遵守的项目事实和操作流程。
通用个人协作规则仍以用户全局 `AGENTS.md` 为准；面向用户的功能说明以
`README.md` 为准，贡献流程以 `CONTRIBUTING.md` 为准，不要把可漂移的版本号
或完整命令清单复制到这里。

## 项目身份

- 包名、CLI 命令、仓库名：`ip-x`；命令带中划线，例如
  `ip-x diagnose example.com`。
- Rust 库 crate：`ip_x`，导入方式为 `use ip_x::...`。
- 公开错误类型：`IpXError`。
- 仓库：`https://github.com/pplmx/ip-x`。
- 这是个人自用工具，不维护历史别名、兼容层或弃用通知。
- 包名、命令和仓库名固定为 `ip-x`；不要改成 `ipx`，也不要拆分包名与
  命令名。

## 代码入口与文档职责

- CLI 入口：`src/bin/ip-x/main.rs`；子命令和参数定义在
  `src/bin/ip-x/cli/`。
- 公共库入口：`src/lib.rs`；行为实现按模块组织在 `src/`。
- 探测 API：单次探测使用 `http::probe_with_options`、
  `http2::probe_with_options`、`http3::probe_with_options` 或
  `tls::probe_with_options`；重复探测使用 `probe::http_repeat`、
  `probe::http2_repeat`、`probe::http3_repeat` 或 `probe::tls_repeat`。
  选项由 `HttpProbeOptions` / `TlsProbeOptions` 构造，信任策略统一使用
  `TlsTrust`；不要新增按参数组合复制的位置参数 wrapper。
- 集成测试：`tests/`；使用进程内 fixture，不依赖外部网络。
- 用户可见行为、参数和限制：`README.md` 是权威正文。
- 版本、依赖、lints、crate 元数据：`Cargo.toml` 和 `Cargo.lock`。
- 工具链与 MSRV：由 `rust-toolchain.toml` 和 `Cargo.toml` 的
  `rust-version` 定义，不要在文档里硬编码版本号。
- 检查任务：`justfile`。格式化、lint、Markdown、文档、测试用 `just`，
  不要另造脚本入口。
- Markdown lint：`rumdl`，配置在 `.rumdl.toml`；不要用其他 Markdown
  linter 替代。
- 公共 API 基线：`api-baseline.txt`。不要手工编辑；有意改动公共 API 后
  运行 `just public-api-baseline` 并检查 diff。
- 发布流程的权威实现：`.github/workflows/cd.yml`、
  `.github/workflows/publish.yml`、`.github/workflows/release-asset.yml`
  以及 `.github/scripts/` 中的发布脚本；发布说明正文来自 `CHANGELOG.md`。

## 开发检查

- 修改后先跑 `just quick`（fmt、clippy、rumdl、doc、doctest、测试）。
- 发布前或需要完整门禁时跑 `just ci`（`quick` 加上 coverage、MSRV、
  audit、deny、public-api-check）。
- 检查命令不要用其他等价工具替代 `just` 中已有的门禁；不要绕过
  `-D warnings`、Markdown 检查或公共 API 检查。
- 测试必须确定性、隔离、无外网；TCP/TLS fixture 在关闭连接前要考虑平台
  差异（例如 Windows 上未读数据后立即关闭可能变成 abort），避免依赖
  瞬时连接失败类型的脆弱断言。
- 用户可见行为、CLI 参数、输出格式或公共 API 变化时，同步更新相关文档；
  `README.md` 和 `CHANGELOG.md` 的发布说明要保持可验证。

## 发布流程

只有用户明确要求发布时才执行发布、打 tag、push 或发布到 crates.io。发布时：

1. 在 `Cargo.toml` 更新版本；运行 `cargo check --locked` 确保
   `Cargo.lock` 同步。版本号只维护在 `Cargo.toml`。
2. 在 `CHANGELOG.md` 增加或更新对应版本的
   `## [X.Y.Z] - YYYY-MM-DD` 段落。tag `vX.Y.Z` 的 GitHub Release 正文由
   `cd.yml` 使用 `extract-release-notes` 从该段落提取。
3. 运行 `just ci`。本地可再用
   `cargo publish --dry-run --locked --registry crates-io` 验证打包；如果
   本地 Cargo 配置了镜像，发布相关命令必须显式指定 `--registry crates-io`。
4. 提交改动后创建 annotated tag `vX.Y.Z`，推送 `main` 和 tag。tag 必须匹配
   `cd.yml` 的 `v?[0-9]+.[0-9]+.[0-9]+` 规则。
5. 推送 tag 会触发 `.github/workflows/cd.yml`：
    - `test`：在 Ubuntu 上运行 locked 测试。
    - `release`：从 `CHANGELOG.md` 提取发布说明并创建 GitHub Release。
    - `publish`：按 `cd.yml` matrix 构建并上传二进制与 sha256。
    - `publish-cargo`：使用仓库 secret `CARGO_REGISTRY_TOKEN` 发布到
      crates.io。
6. 发布完成后检查两个结果：crates.io 上出现对应版本、GitHub Release
   资产完整（`gh release view vX.Y.Z --repo pplmx/ip-x`）。

### 发布流程的硬性约束

- `publish-cargo` 必须只依赖 `test`，不能依赖二进制资产矩阵或 `release`；
  某个平台 runner 容量不足不能阻塞 crate 发布。
- macOS 二进制资产与 CI 测试使用 `macos-15-intel`，其中
  `aarch64-apple-darwin` 通过交叉编译生成；不要把 macOS job 改回
  `macos-latest`，避免再次受 GitHub 托管 arm64 runner 容量排队影响。
- `publish` matrix 必须保持 `fail-fast: false`，避免一个平台失败取消其他
  平台资产上传。
- release 资产文件名格式固定为
  `ip-x-<tag>-<os_name>-<architecture>.tar.gz` 及对应 `.sha256`，由
  `cd.yml` 和 `release-asset.yml` 保持一致。
- 如果 CD 的 crate 发布被阻塞，可用 `.github/workflows/publish.yml` 手动
  `workflow_dispatch`：输入要发布的 `ref`（例如 tag）和 `dry-run`。
- 如果某个平台资产缺失，用 `.github/workflows/release-asset.yml` 手动
  `workflow_dispatch` 重建并上传到已有 tag；输入只有 `tag`（可带或不带
  `refs/tags/` 前缀）和 `target`（默认 `aarch64-apple-darwin`），
  `os`、`os_name` 与 `architecture` 由 `target` 推导。上传后必须下载资产并
  用 `shasum -a 256 -c` 校验，同时确认二进制架构与目标一致。
- 发布和修复失败后优先修根因；不要通过删除资产、跳过检查、手工改
  `api-baseline.txt` 或改回旧名来让流程变绿。
