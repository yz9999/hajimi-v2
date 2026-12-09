# Changelog & VM Compilation Guide

## [0.9.4-hardened] — 2026-12-08（全项目安全加固与工程完善版）

本次更新对照 [AUDIT_AND_OPTIMIZATION.md](AUDIT_AND_OPTIMIZATION.md) 完成了全仓库安全漏洞修复、协议状态机加固、数据面内存与并发优化、桌面端持久化与无阻塞改造，以及构建/CI/文档清理。

### 1. 特权守护与驱动边界加固（P0-1 / P0-2 / P0-3 / D1–D10）
- **三端 IPC 客户端鉴权重构**（`daemon/crates/hajimi-ipc`、`daemon/crates/hajimi-daemon`）：
  - 移除 Linux / macOS 按 `uid 500..65534` 直接放行的旁路及生产环境 `HAJIMI_ALLOW_UNSIGNED_DEV` / `HAJIMI_STRICT_AUTHENTICODE` 环境变量后门。
  - 将客户端路径校验从临时目录黑名单升级为**系统安装目录白名单** + 文件/父目录属主与非组写/全局可写（`mode & 0o022 == 0`）核验；Linux 非 root 调用强制经 `pkcheck`（绑定 `/proc/<pid>/stat` `starttime` 防 PID 复用）；macOS 要求控制台属主并通过 `/usr/bin/codesign --verify --strict` 校验。
- **IPC 参数白名单与职责收敛**：
  - 新增 `validate.rs`，严格校验 `ActivateTun` 的网卡名、MTU（`576..=9000`）、IPv4 CIDR（`198.18.0.0/15`）与劫持 DNS 地址（`198.18.0.0/15` 或 `fd00:1a71::/64`）。
  - 从 root/SYSTEM 守护进程中移除用户会话级 `SetSystemProxy` 与 `SetAutoStart` 执行逻辑，交由普通用户态桌面端直接管理；禁用无收包泵的 Windows 守护进程 TUN 路由黑洞路径。
- **管道、并发、安装器与回滚日志**：
  - Windows 命名管道 SDDL 收紧为 `0x0012019b`（剥离普通用户 `FILE_CREATE_PIPE_INSTANCE` 抢注权限）并启用 `FILE_FLAG_FIRST_PIPE_INSTANCE`；服务注册使用 `SHGetKnownFolderPath` 与带引号 `binPath`。
  - Unix IPC 增加 5s 读写超时与 16 并发连接上限；禁止对 `/var/run` 等系统目录执行 `chmod`；`recv_fd` 增加 `MSG_CTRUNC` 截断检查与多余 FD 关闭。
  - `NetworkRollbackJournal` 升级为防符号链接 / NTFS Junction 的临时文件原子替换写入，macOS 支持原有 DNS 快照恢复，Linux 按 `fwmark 0x1a71` / `lookup 2026` 精确清理策略路由。
- **Windows `wintun.dll` 防劫持**（`tun_pump.rs`、`native-gui/src/platform.rs`）：
  - 彻底移除 `%LOCALAPPDATA%\Hajimi` 驱动加载与释放路径（并自动清理旧版残留），仅从 `%ProgramFiles%\Hajimi` 或程序同目录以 `LoadLibraryExW(LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` 加载，且加载前强制校验官方 Wintun 0.14.1 四架构（`x86_64` / `aarch64` / `x86` / `arm`）SHA-256 指纹。

### 2. 本地控制面与运行时加固（P0-4 / C4–C7 / C12 / C14 / C16 / C22–C24）
- **防远程订阅劫持控制面**（`clash_yaml.rs`、`lib.rs`）：导入 Clash YAML / Surge `.conf` / JSON 与刷新订阅时，严格忽略外部 `external-controller` / `secret`，保留本地控制器地址、密钥与监听端口。
- **REST 控制器与 WebUI 加固**（`controller.rs`、`webui.rs`）：
  - 强制绑定回环地址并在所有路由（含 `GET /`）校验 `peer_addr().ip().is_loopback()`；回退密钥改用 `OsRng` 生成 32 字节密码学随机数。
  - 非空精确 `Host` 与解析后精确 `Origin` 校验、变更接口强制 `Content-Type: application/json`、10s 超时、32 并发信号量、`>1 MiB` 返回 `413`、非法 JSON 返回 `400`。
  - WebUI `<script>` 注入 `API_KEY` 改用 JSON 序列化并转义 `<>&\u2028\u2029` 阻断 XSS；`/v1/profiles/current` 默认脱敏全部节点凭据与私钥。
- **FFI、SSRF 与 UDP NAT 并发修复**（`ffi.rs`、`ruleset.rs`、`lib.rs`）：
  - `ffi.rs` 全部 `extern "C"` 导出函数包裹 `catch_unwind`，消除持锁 `block_on` 与 Tokio 线程内嵌套 `block_on` panic。
  - 远程规则集/订阅/GeoIP 下载拦截私网、链路本地（云元数据 `169.254.0.0/16`）、Fake-IP 及跨源回环重定向；压缩响应超限明确报错拒绝静默截断。
  - UDP NAT 拨号由 `Notify` 改为状态化 `watch` 单飞唤醒，会话回收增加 `Arc::ptr_eq` 守卫。

### 3. 19 协议线级状态机加固（P0-5 / P1–P7 / P9 / L2）
- **REALITY 防无证书中间人绕过**（`reality_tls13.rs`）：强制通过叶证书 HMAC-SHA512 与 `CertificateVerify` Ed25519 验签后方可接受 `Server Finished`。
- **WireGuard 防重放窗口抗污染**（`wireguard.rs`）：拆分为只读 `check()` → AEAD 解密验签 → `commit()`，并禁止当前会话认证失败包穿透污染 `prev_wg`。
- **SSH 主机密钥默认钉扎与通道限长**（`ssh_tunnel.rs`）：未配置 `host-key` 且未显式开启 `skip_cert_verify` 时默认拒绝并提示服务端 `SHA256:...` 指纹；通道包解码强制 `<= 256 KiB` 上限。
- **抗量子防降级、SS2022 防重放与有界缓冲**（`connector.rs`、`udp_relay.rs`、`qveil.rs`、`snell.rs`、`ssr.rs`、`inbound_server.rs`、`quic_mux.rs`）：
  - PQC 混合密钥交换仅对明确的握手组不支持错误回退，阻断 TCP RST 主动降级；`PqcPolicy::True` 禁止任何回退。
  - SS2022 严格校验 Base64 PSK 长度、服务端校验 `±30s` 时间戳与 60s Salt 去重、UDP 增加每会话 `ReplayWindow2048`。
  - 入站 10s 握手超时、域名/IP 回环反射拦截、无 handler 时拒绝 `UDP ASSOCIATE` 直连泄漏并锁定对端 IP。
  - `snell` / `ssr` HTTP 混淆头增量扫描 + 16 KiB 上限；QUIC / QVeil 数据报分发全面改为有界 `mpsc::channel(1024)`；全链路透传 `self.fwmark`；`OutboundNodeSpec` 手写 `Debug` 脱敏。

### 4. 加密 DNS、GeoIP 与用户态 TUN 栈加固（C1–C3 / C8–C11 / C15 / C17）
- **严格加密 DNS 与抗投毒**（`hajimi-dns`）：配置加密上游后默认禁止用户查询回退明文 53 端口（仅保留无递归环路的加密上游自身域名 bootstrap）；校验 UDP 源地址、`TxID`、`QR=1` 与 Question `QNAME`/`QTYPE`；正缓存 TTL 钳制 `1..=86400s`；DoQ 缓存复用 `Endpoint` 与 `Connection`；`flush_caches` 保留活跃 `FakeIpPool`（单锁严格 LRU + 拒绝 IP 字面量）。
- **MMDB 安全解码**（`hajimi-routing`）：递归限深 32 + 步数预算、禁止 `pointer -> pointer`、全算术 `checked_*` 防溢出与保留区间下溢。
- **TUN 内存与抗洪泛**（`hajimi-dataplane`）：每流缓冲从 `2×512 KiB` 降至 `2×64 KiB`（降幅 87.5%）、`O(1)` 四元组索引、半开连接独立上限 `256`（SYN 洪泛不驱逐活跃 ESTABLISHED 流）、`pending_dns` 封顶 `1024`、干净丢弃 IPv4/IPv6 分片包。

### 5. 桌面端 GUI、仓库凭据脱敏与 CI/打包体系（P0-6 / P0-7 / §4）
- **凭据脱敏**：清除 `tests/fixtures/*`、`lib.rs`、`qveil.rs`、`sudoku.rs`、`proxies.rs` 中全部真实公网 IP 与测试密钥，统一替换为 RFC 5737/3849 文档地址。
- **GUI 稳定性与隐私权限**（`native-gui`）：配置持久化统一改为 `write_private_atomic`（同目录临时文件原子替换 + Unix `0700`/`0600` 权限 + 错误横幅提示），绝不回退共享临时目录；系统代理、开机自启与原生文件对话框移至后台线程；注册 Panic Hook 与 UAC 切换前自动清理系统代理；Windows 优先加载 `msyh.ttc`；界面版本号统一绑定 `CARGO_PKG_VERSION`。
- **构建与 CI**：修复 push 覆盖正式 Release 的缺陷（仅 `v*` Tag 或手动勾选才发版）；接入三套 Rust 单测、3 个 C11 回归测试、`rustfmt`、`clippy`、`cargo-audit`、`gitleaks`；清理废弃 Flutter 脚本与损坏的 Inno 安装器，统一 NSIS（安装至 `%ProgramFiles%\Hajimi`）与三端打包脚本；补齐 `LICENSE`、`SECURITY.md`、`rust-toolchain.toml` 并重写 `ARCHITECTURE.md`、`THIRD_PARTY_NOTICES.txt`。

---

## 虚拟机编译与验证指南

将整个项目目录拷入安装了稳定版 Rust（`https://rustup.rs`，推荐 `1.81+`）的虚拟机后，按平台执行以下命令即可验证全部测试并产出安装包：

### 1. Linux 虚拟机（Ubuntu 22.04 / 24.04 / Debian 12）
```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config dpkg-dev libx11-dev libxkbcommon-dev \
  libxkbcommon-x11-dev libwayland-dev libgl1-mesa-dev libegl1-mesa-dev

# 1) 运行全套 Rust 单元测试 + C11 ABI / Linux IPC / 线级向量回归测试
make test
make test-c

# 2) 零警告编译检查
RUSTFLAGS="-D warnings" cargo check --manifest-path core/Cargo.toml --workspace --all-targets
RUSTFLAGS="-D warnings" cargo check --manifest-path daemon/Cargo.toml --workspace --all-targets
RUSTFLAGS="-D warnings" cargo check --manifest-path native-gui/Cargo.toml --all-targets

# 3) 一键编译 Release 并打包 .deb 与 Portable .tar.gz（产物在 release-installer/）
./scripts/build-all-platforms.sh
```

### 2. Windows 虚拟机（Windows 10 / 11 + Visual Studio Build Tools C++ + Rust MSVC）
```powershell
# 1) 运行核心、守护进程与 GUI 单元测试
cargo test --manifest-path core/Cargo.toml --workspace
cargo test --manifest-path daemon/Cargo.toml --workspace
cargo test --manifest-path native-gui/Cargo.toml

# 2) 零警告编译检查
$env:RUSTFLAGS = "-D warnings"
cargo check --manifest-path core/Cargo.toml --workspace --all-targets
cargo check --manifest-path daemon/Cargo.toml --workspace --all-targets
cargo check --manifest-path native-gui/Cargo.toml --all-targets --features embed-win-bundle
Remove-Item Env:RUSTFLAGS

# 3) 一键构建单文件版 + 便携包（若已装 NSIS 可追加 -Installer 生成 Setup.exe，产物在 release-installer\）
powershell -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1 -SkipTests
```

### 3. macOS 虚拟机 / 宿主机（macOS 14.0+，Xcode Command Line Tools）
```bash
# 运行全套测试并构建 arm64 + x86_64 + Universal .dmg（产物在 release-installer/）
./scripts/build-all-platforms.sh
```
