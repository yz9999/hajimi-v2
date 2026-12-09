# Hajimi Desktop v2 (`v0.9.4`) · 哈基米

**纯 Rust 编写的 19 协议跨平台原生代理与零信任隧道桌面客户端（Windows / macOS 14+ / Linux）**

`hajimi-v2` 采用 100% 纯 Rust 异步网络与密码学栈从零构建，**零 `sing-box` / `mihomo` / Go / C++ 核心运行时依赖**，桌面端基于 `egui` / `eframe` 原生 OpenGL GPU 即时渲染（**零 Electron / WebView 内存膨胀**），集成了抗量子混合密钥交换（`X25519MLKEM768`）、用户态双栈零泄漏 TUN 虚拟网卡、加密 DNS 引擎、UCB1 自适应智能选路与 50 款内置高阶主题。

## 核心特性

- **纯 Rust 19 协议全栈矩阵（含 NIST FIPS 203 抗量子安全）**
  原生实现从经典 AEAD、QUIC 多路复用隧道到前沿抗审查与后量子协议的完整线级（Wire-level）状态机，内置节点四级安全评级徽章（零信任 PQC/REALITY、强认证 AEAD、免验 CA 警示、弱保护警示）。
- **双栈零泄漏 TUN 虚拟网卡与特权隔离架构**
  基于 `smoltcp` 用户态 TCP/IP 协议栈构建 IPv4/IPv6 双栈虚拟网卡（`198.18.0.0/15` + `fd00:1a71::1/126`，全局拆分 `::/1` 与 `8000::/1`）。Windows 采用官方 WHQL 签名 `wintun.dll` 高速环形缓冲区；macOS（`utun`）与 Linux（`tun`）支持通过 `hajimi-daemon` 特权守护服务经 Unix Domain Socket `SCM_RIGHTS` 安全传递网卡文件描述符。内置物理出口自动绑定（`SO_MARK` / `IP_BOUND_IF` / Windows 物理 `ifIndex`）防环路机制与崩溃安全回滚日志（`NetworkRollbackJournal`），异常退出重启后自动恢复宿主机 DNS 与系统代理。
- **零 DNS 泄漏加密解析引擎（`hajimi-dns`）**
  原生支持 DoH（DNS-over-HTTPS）、DoT（DNS-over-TLS）、DoQ（DNS-over-QUIC）及传统 UDP/TCP 并发竞速解析；内置双栈 Fake-IP 映射池（LRU 循环回收）与写时复制（CoW）高速缓存，在内存层直接拦截 UDP/TCP 53 端口并在分流模式下阻断国内 DoH/DoT 绕过泄漏。
- **无锁热重载分流引擎与 UCB1 智能调度（`hajimi-routing`）**
  支持域名后缀字典树（Suffix Trie）、关键字、IP-CIDR、本地进程名匹配（`PROCESS-NAME`）、热加载 `Country.mmdb` GeoIP 以及远程 `RULE-SET` 规则集（兼容 Surge 与 Clash / ACL4SSR 格式）。结合多臂老虎机算法（**UCB1**）、EWMA 延迟、P95 抖动与网络质量指数（**NQI**）动态优选节点，全配置通过 `ArcSwap` 实现零断流热切换。
- **DPI 包长整形与流量伪装**
  支持实时切换 `Off`（零拷贝直通）、`Balanced`（握手阶段重分帧）与 `Stealth`（全周期包长整形隐匿）三种流量形态控制模式。
- **低功耗原生 GPU 桌面端与零开销静默日志**
  默认窗口 `930×592`（支持缩放至 `735×480` 紧凑响应式布局），显式关闭 MSAA / Depth / Stencil 冗余帧缓冲，后台空闲自动降至 `5s` 超低频休眠重绘。内置 **50 款主题**与 3 种导航布局（`L1` 宽栏、`L2` 顶栏胶囊、`L3` 窄轨图标）、`Ctrl+K` / `Cmd+K` 全局命令面板与拖拽导入。**内核日志默认关闭且全级别彻底静默**（通过原子开关与 `klog!` 宏在字符串格式化前直接短路，零堆分配、零系统时间调用、零锁竞争、零重绘唤醒），排查连接时支持一键热开启与导出。

## 支持的 19 种协议矩阵

| 协议分类 | 协议名称 | 传输载体与多路复用 | 核心加密与抗审查特性 |
| :--- | :--- | :--- | :--- |
| **抗量子双栈** | **QVeil** | UDP QUIC 伪装 + TCP TLS 1.3 自动回退 | `X25519MLKEM768` 后量子混合密钥封装、动态端口跳跃（Port Hopping）、多路流复用 |
| **Xray 生态** | **VLESS** | TCP / WS / HTTP/2 / XHTTP | 0.5-RTT、`xtls-rprx-vision` 流控、REALITY X25519 零证书窃取伪装、RFC 8879 Brotli 证书压缩、XUDP |
| **Xray 生态** | **VMess** | TCP / TLS / WS / HTTP/2 | VMess AEAD 嵌套 HMAC KDF、分块 AES-GCM / ChaCha20-Poly1305、SHAKE128 长度掩码 |
| **Shadowsocks** | **Shadowsocks (AEAD)** | TCP & 原生 UDP Relay | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` |
| **Shadowsocks** | **Shadowsocks-2022** | TCP & SIP022 AEAD UDP | `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` |
| **ShadowsocksR** | **SSR** | TCP | 兼容流密码与 `auth_aes128_md5` / `auth_aes128_sha1` 协议插件、`http_simple` / `tls1.2_ticket_auth` 混淆 |
| **TLS 隧道** | **Trojan** | TLS / WS / HTTP/2 / XHTTP / mKCP | 标准 SHA224 凭据认证 + 多传输层承载 + Trojan UDP 转发 |
| **TLS 抗指纹** | **AnyTLS v2** | TLS 1.3 内置多路复用 (`SYN`/`PSH`/`FIN`) | SHA-256 认证、可配置包填充策略（消除 TLS-in-TLS 指纹）、UDP-over-TCP v2 |
| **QUIC 家族** | **Hysteria2** | QUIC v1 / QUIC v2 (HTTP/3) | HTTP/3 `/auth` 握手、Salamander UDP 混淆、`0x401` 原生 UDP 数据报转发、可选 PQC |
| **QUIC 家族** | **Hysteria v1** | QUIC | 自定义认证令牌与高速 QUIC 流/数据报传输 |
| **QUIC 家族** | **TUIC v5** | QUIC v1 / QUIC v2 | UUID + Token 0-RTT 认证、原生 QUIC Stream / Datagram 双模式 UDP 转发 |
| **轻量加密** | **Snell (v1 ~ v5)** | TCP (支持 0-RTT 连接池复用与链式代理) | RFC 9106 Argon2id 密钥派生、AES-128-GCM 偶字节交换填充、`obfs=http/tls` 兼容 |
| **HTTP/2 & MASQUE** | **TrustTunnel** | HTTP/2 & HTTP/1.1 自动回退 | HTTP/2 Extended CONNECT、RFC 9298 MASQUE UDP-over-HTTP Capsule 封装、大帧窗口优化 |
| **三层 VPN** | **WireGuard** | UDP (`smoltcp` 用户态 TCP/UDP 封装) | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`、单调 TAI64N 防重放、同公钥多端点自动故障切换 |
| **低熵混淆** | **Sudoku (v0.5.2)** | TCP / HTTP 伪装 / WebSocket | 288 种 4×4 数独谜题字节映射、任意位置零协商填充、KIP X25519 密钥协商、AEAD 记录层、自适应下行模式 |
| **时间桶混淆** | **Mieru v3** | TCP & UDP | 2 分钟时间桶 PBKDF2 密钥轮换、XChaCha20-Poly1305 全加密帧与随机填充 |
| **安全外壳** | **SSHv2** | TCP (`direct-tcpip` 隧道转发) | 纯 Rust `curve25519-sha256`、`ssh-ed25519` 主机密钥校验、`aes256-gcm@openssh.com` |
| **标准代理** | **SOCKS5 / SOCKS5-TLS** | TCP & `UDP ASSOCIATE` | 支持用户名/密码认证及 TLS 加密上游 SOCKS5 |
| **标准代理** | **HTTP / HTTPS** | HTTP `CONNECT` / TLS | 支持 Basic Auth 认证与 HTTPS 加密正向代理 |

## 仓库架构

```text
hajimi-v2/
├── core/                           # 纯 Rust 核心数据面与控制面 Workspace
│   └── crates/
│       ├── hajimi-core-api/        # 运行时引擎、多格式配置解析、REST 控制器、内置 WebUI、Wintun/Unix TUN 泵与 C ABI
│       ├── hajimi-protocol/        # 19 种出站协议线级实现、入站 HTTP/SOCKS5 服务、包长整形与 UCB1 评分器
│       ├── hajimi-dataplane/       # smoltcp 用户态双栈 TUN 协议栈、L3/L4 报文解析与 TLS SNI / HTTP Host 嗅探
│       ├── hajimi-dns/             # DoH / DoT / DoQ / UDP / TCP 解析器、严格加密防泄漏、CoW 缓存与双栈 Fake-IP 引擎
│       └── hajimi-routing/         # 后缀字典树、进程名匹配器、内置规则集与限深安全 MaxMind MMDB GeoIP 解析器
├── daemon/                         # 跨平台最小权限隔离守护服务 Workspace
│   ├── crates/
│   │   ├── hajimi-daemon/          # macOS LaunchDaemon / Linux Systemd / Windows Service TUN 服务与原子回滚日志
│   │   └── hajimi-ipc/             # 可信安装路径白名单校验与 Unix SCM_RIGHTS 跨进程文件描述符传递
│   └── assets/windows/wintun.dll   # Windows 官方签名 Wintun 0.14.1 虚拟网卡驱动（运行时强制 SHA-256 核验）
├── native-gui/                     # Hajimi-Desktop 原生跨平台 GPU 桌面客户端 (eframe / egui)
├── scripts/                        # Windows NSIS / Linux .deb / macOS .dmg 自动化构建与打包脚本
├── tests/                          # C11 ABI 内存布局、Unix IPC、协议线级向量回归测试与脱敏夹具
├── ARCHITECTURE.md                 # 详细架构与安全边界设计说明书
├── SECURITY.md                     # 安全模型与私密漏洞上报指南
├── LICENSE                         # Apache License 2.0
└── hajimi.example.conf             # 19 协议完整配置示例文件
```

## 配置兼容与快速使用

### 多格式订阅与配置直读
桌面端支持**文件拖拽导入**、**本地文件浏览导入**、**远程订阅 URL 自动拉取（含 UA 轮换与代理回退）**以及**剪贴板分享链接批量导入**，原生兼容：
1. **Surge / Hajimi `.conf`**：完整支持 `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]`、`[WireGuard ...]` 语法。
2. **Clash / Mihomo `.yaml`**：原生解析节点、策略组（`select` / `url-test` / `fallback` / `load-balance`）、`rule-providers` 与分流规则（导入时自动隔离忽略外部 `external-controller` / `secret`，防止远程订阅篡改本地控制面）。
3. **QVeil `.json` / `.jsonc`** 与 **Hajimi JSON** 持久化配置。
4. **Base64 / 多行分享链接**：支持 `qveil://`、`vless://`、`vmess://`、`ss://`、`ssr://`、`trojan://`、`hy2://`、`hysteria://`、`tuic://`、`anytls://`、`snell://`、`wg://`、`socks5://`。

### 桌面端常用快捷键
- `Ctrl/Cmd + K`：打开全局快捷命令面板（秒切分流模式、节点、DPI 包长整形、DNS 缓存刷新、内核日志开关、50 款主题）。
- `Ctrl/Cmd + R`：并发探测全部节点真实握手延迟。
- `Ctrl/Cmd + 1 ~ 9`：快速切换「概览、节点、订阅、规则、DNS、连接、日志、TUN 诊断、主题外观」九大页面。

### 本地控制接口与内置 WebUI
核心默认仅在回环地址 `127.0.0.1:6171` 启动带对端回环校验与鉴权保护（常量时间 `X-Key` 请求头 + `Host` / `Origin` / `Sec-Fetch-Site` 防护 + `OsRng` 随机密钥）的本地控制器与可视化 Web 控制台：
- `GET /`：本机浏览器访问内置 Web 控制中心。
- `GET /v1/traffic`、`GET /v1/requests/active`、`POST /v1/requests/kill`：实时上下行速率与活跃连接管理。
- `GET /v1/policies`、`GET /v1/policy_groups`、`POST /v1/policy_groups/select`、`POST /v1/policy_groups/test`：节点策略与并发测速。
- `POST /v1/dns/flush`、`POST /v1/rulesets/refresh`：刷新加密 DNS 响应缓存（保持活跃 Fake-IP 不断流）与远程规则集。
- `GET /v1/logs`、`POST /v1/logs/enabled`、`POST /v1/logs/clear`：查看日志、热切换内核日志静默开关与清空缓冲。

## 从源码编译

环境要求：安装最新稳定版 Rust 工具链（`rustup`，仓库自带 `rust-toolchain.toml`）。

### Windows (`x64` / `ARM64`)
一键跑完测试并生成独立单文件版、便携压缩包与可选 NSIS 安装包（产物位于 `release-installer\`）：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1
# 如需同时编译 NSIS 安装包（需安装 NSIS）：
powershell -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1 -Installer
```
也可手动编译单文件独立版：
```powershell
cargo build --manifest-path daemon/Cargo.toml --bin hajimi-daemon --release
$env:HAJIMI_WIN_DAEMON_EXE = (Resolve-Path "daemon/target/release/hajimi-daemon.exe").Path
cargo build --manifest-path native-gui/Cargo.toml --release --features embed-win-bundle
```
编译产物位于 `native-gui\target\release\Hajimi-Desktop.exe`。

### Linux (`x64` / `ARM64`)
Ubuntu / Debian 需先安装基础图形头文件：
```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config dpkg-dev libx11-dev libxkbcommon-dev \
  libxkbcommon-x11-dev libwayland-dev libgl1-mesa-dev libegl1-mesa-dev

./scripts/build-all-platforms.sh
```
脚本会自动运行全套测试并在 `release-installer/` 下生成便携包 `.tar.gz` 与 Debian/Ubuntu 安装包 `.deb`。

### macOS (`macOS 14.0+` Apple Silicon / Intel / Universal)
```bash
./scripts/build-all-platforms.sh
```
自动完成 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 双架构编译、`lipo` 合并签名并在 `release-installer/` 下生成 `.dmg` 镜像（支持通过 `MACOS_SIGN_IDENTITY` 与 `MACOS_NOTARY_PROFILE` 环境变量启用 Developer ID 签名与公证）。

### 运行自动化测试套件
```bash
# 使用 Make（Linux / macOS）
make test && make test-c

# 或直接使用 Cargo（全平台）
cargo test --manifest-path core/Cargo.toml --workspace
cargo test --manifest-path daemon/Cargo.toml --workspace
cargo test --manifest-path native-gui/Cargo.toml
```

## 使用的开源项目与致谢

`hajimi-v2` 的构建离不开众多优秀的 Rust 社区库、系统驱动与前沿网络协议开源项目。特此向以下开源项目及其维护者致谢：

### 一、Rust 异步运行时、网络栈与并发基础设施

| 项目名称 | 在本项目中的用途 | 项目地址 |
| :--- | :--- | :--- |
| **Tokio** | 多线程异步 I/O 运行时、定时器与任务调度 | https://github.com/tokio-rs/tokio |
| **smoltcp** | 用户态 IPv4/IPv6 双栈 TUN 数据面与 WireGuard 内部 TCP/IP 协议栈 | https://github.com/smoltcp-rs/smoltcp |
| **Quinn** | 纯 Rust 异步 IETF QUIC (v1/v2) 传输层实现（承载 Hysteria / TUIC / DoQ / QVeil） | https://github.com/quinn-rs/quinn |
| **h2** / **http** | 纯 Rust HTTP/2 帧协议栈（承载 TrustTunnel MASQUE、gRPC/H2 与 DoH） | https://github.com/hyperium/h2 |
| **socket2** | 跨平台底层 Socket 参数控制（物理网卡绑定、`SO_MARK`、缓冲区调优） | https://github.com/rust-lang/socket2 |
| **arc-swap** | 配置、分流器与规则集的无锁原子指针热替换（`ArcSwap`） | https://github.com/vorner/arc-swap |
| **parking_lot** | 紧凑型高性能用户态 `Mutex` 与 `RwLock` 同步原语 | https://github.com/Amanieu/parking_lot |
| **Serde** | 配置文件、REST 控制接口、IPC 消息与主题包的序列化框架 | https://github.com/serde-rs/serde |
| **rust-brotli** | RFC 8879 TLS 证书 Brotli 压缩与 HTTP 响应解压 | https://github.com/dropbox/rust-brotli |
| **flate2-rs** | Gzip / Zlib / Deflate 纯 Rust 订阅与规则集解压 | https://github.com/rust-lang/flate2-rs |

### 二、密码学、TLS 安全与抗量子算法库

| 项目名称 | 在本项目中的用途 | 项目地址 |
| :--- | :--- | :--- |
| **Rustls** | 内存安全的现代 TLS 1.2 / TLS 1.3 客户端与证书校验实现 | https://github.com/rustls/rustls |
| **webpki-roots** | Mozilla CA 根证书信任锚集合 | https://github.com/rustls/webpki-roots |
| **ring** | 高性能底层密码学与 AEAD 原语支撑 | https://github.com/briansmith/ring |
| **fips203** | 纯 Rust 常量时间 NIST FIPS 203 (`ML-KEM-768`) 抗量子密钥封装实现 | https://github.com/integritychain/fips203 |
| **RustCrypto** | 纯 Rust 对称密码与哈希算法族（`aes-gcm`、`chacha20poly1305`、`sha2`、`sha3`、`blake2`、`hkdf`、`hmac`、`argon2`、`zeroize`） | https://github.com/RustCrypto |
| **BLAKE3** | Shadowsocks-2022 (SIP022) 高速会话子密钥派生哈希算法 | https://github.com/BLAKE3-team/BLAKE3 |
| **dalek-cryptography** | `x25519-dalek`、`curve25519-dalek`、`ed25519-dalek` 椭圆曲线密钥交换与签名（用于 REALITY、WireGuard、SSHv2、Sudoku、QVeil） | https://github.com/dalek-cryptography |

### 三、跨平台 GPU 桌面界面与虚拟网卡驱动

| 项目名称 | 在本项目中的用途 | 项目地址 |
| :--- | :--- | :--- |
| **egui / eframe** | 纯 Rust 跨平台即时模式 OpenGL GPU 桌面图形界面框架 | https://github.com/emilk/egui |
| **image-rs** | 纯 Rust 窗口与托盘图标图像解码库 | https://github.com/image-rs/image |
| **Wintun** | WireGuard 官方 Windows 高性能三层虚拟网卡驱动（`wintun.dll`） | https://www.wintun.net/ （镜像：https://github.com/WireGuard/wintun ） |

### 四、协议规范参考与规则集生态

| 项目名称 | 协议规范与生态致谢说明 | 项目地址 |
| :--- | :--- | :--- |
| **Xray-core** | VLESS、`xtls-rprx-vision`、REALITY、VMess AEAD 与 XUDP 协议规范参考 | https://github.com/XTLS/Xray-core |
| **Shadowsocks-rust** | Shadowsocks Classic AEAD 与 SIP022 Shadowsocks-2022 协议规范参考 | https://github.com/shadowsocks/shadowsocks-rust |
| **Hysteria** | Hysteria v1 / Hysteria2 协议与 Salamander 混淆规范参考 | https://github.com/apernet/hysteria |
| **TUIC** | TUIC v5 QUIC 代理协议规范参考 | https://github.com/EAimTY/tuic |
| **AnyTLS** | AnyTLS v2 TLS 填充与多路复用协议规范参考 | https://github.com/anytls/anytls-go |
| **TrustTunnel** | TrustTunnel HTTP/2 Extended CONNECT 与 MASQUE 隧道协议规范参考 | https://github.com/TrustTunnel/TrustTunnel |
| **WireGuard** | WireGuard `Noise_IKpsk2` 安全隧道协议规范参考 | https://www.wireguard.com/ |
| **Mieru** | Mieru v3 时间桶密钥派生与抗探测协议规范参考 | https://github.com/enfein/mieru |
| **Sudoku** | Sudoku 4×4 数独字节编码混淆与 KIP 握手协议规范参考 | https://github.com/SUDOKU-ASCII/sudoku |
| **Mihomo** | Clash.Meta YAML 订阅格式与 `rule-providers` 规则生态兼容参考 | https://github.com/MetaCubeX/mihomo |
| **Loyalsoldier/geoip** | MaxMind MMDB 定制 GeoIP 数据库生态兼容 | https://github.com/Loyalsoldier/geoip |
| **ACL4SSR** | 分流规则集（Rule-Set）生态格式兼容 | https://github.com/ACL4SSR/ACL4SSR |

## 开源许可与免责声明

本项目基于 [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) 协议开源（第三方依赖遵循其各自许可证，详见仓库内 `THIRD_PARTY_NOTICES.txt`）。

本软件仅用于网络协议工程研究、跨平台异步系统编程学习、企业零信任安全接入与合法的隐私保护场景，请严格遵守所在国家与地区的法律法规。
