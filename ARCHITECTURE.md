# 哈基米 (Hajimi Desktop v2) 跨平台架构与安全设计说明书 (`v0.9.4`)

本文档描述 `hajimi-v2` 的当前真实工程架构（**纯 Rust 19 协议网络核心 + `egui/eframe` 原生 GPU 桌面端 + 跨平台最小权限 TUN 守护服务**），替代早期 `v0.5.0`（Flutter UI / 18 协议）历史设计文档。

---

## 1. 总体架构与进程模型

`hajimi-v2` 采用 100% 纯 Rust 技术栈构建，不依赖 `sing-box`、`mihomo`、Go 运行时、Electron 或 WebView，由三个解耦层组成：

```mermaid
flowchart TB
  subgraph UserSpace["用户态进程 · Hajimi-Desktop (native-gui + hajimi-core-api)"]
    GUI["egui / eframe OpenGL 原生桌面界面<br/>9 大功能页 · 50 款主题 · 系统代理/自启管理"]
    API["hajimi-core-api 运行时引擎<br/>多格式配置解析 · 本地回环 REST 控制器 · 内置 WebUI · C-ABI"]
    DP["hajimi-dataplane<br/>smoltcp 双栈 TUN 协议栈 · L3/L4 零拷贝解析 · SNI/Host 嗅探"]
    DNS["hajimi-dns<br/>DoH / DoT / DoQ / UDP / TCP · 严格加密防泄漏 · CoW 缓存 · 双栈 Fake-IP"]
    RT["hajimi-routing<br/>零分配后缀树 · 内置+MMDB GeoIP · 远程 RULE-SET · 进程匹配"]
    PROTO["hajimi-protocol<br/>19 种出站协议 · REALITY/ML-KEM-768 · XUDP/QUIC · UCB1 智能调度 · 包长整形"]
    GUI --> API
    API --> DP
    API --> DNS
    API --> RT
    API --> PROTO
  end

  subgraph PrivSpace["特权守护层 · hajimi-daemon (Unix Root / Windows Service)"]
    IPC["hajimi-ipc<br/>64 KiB 长度前缀帧 · 安装路径白名单 · Peer 身份核验 · SCM_RIGHTS"]
    DMN["hajimi-daemon<br/>参数白名单校验 · TUN/utun 创建 · 策略路由 & DNS 接管 · 原子回滚日志"]
    IPC --> DMN
  end

  API -- "Unix Domain Socket (SCM_RIGHTS 传递 TUN FD)" --> IPC
  API -- "Windows SHA-256 校验加载官方签名 wintun.dll" --> OS_WIN["Windows Wintun 环形缓冲网卡"]
  DMN --> OS_UNIX["macOS utun / Linux tun + fwmark 策略路由"]
```

### 1.1 Workspace 与模块职责

| 目录 / Crate | 角色 | 核心实现要点 |
| :--- | :--- | :--- |
| `native-gui` | 原生桌面客户端 (`Hajimi-Desktop`) | 基于 `eframe 0.29` (`glow` OpenGL 后端)，空闲自动降频至 `5s` 休眠重绘；原子私有权限（Unix `0600`）持久化配置；异常退出/崩溃自动清理系统代理残留。 |
| `core/crates/hajimi-core-api` | 核心引擎、控制器与 FFI | 多线程 `tokio` TCP/UDP 转发主循环；Surge `.conf` / Clash.Meta `.yaml` / JSON / 分享链接解析；`127.0.0.1:6171` 鉴权控制器与 WebUI；Wintun / Unix TUN 数据泵；48 字节对齐 `hajimi_core.h` C-ABI（全边界 `catch_unwind` 保护）。 |
| `core/crates/hajimi-protocol` | 19 协议线级状态机 | 纯 Rust 实现 19 种出站协议（TCP + UDP/XUDP）与本地 HTTP/SOCKS5 入站；内置 `X25519MLKEM768` 后量子混合密钥交换、REALITY TLS 1.3、RFC 8879 Brotli 证书压缩、DPI 包长整形与 UCB1 多臂老虎机选路。 |
| `core/crates/hajimi-dataplane` | 用户态双栈 TUN 协议栈 | 基于 `smoltcp` 构建透明 TCP 双向流拼接、UDP 53 DNS 拦截、全锥形 UDP NAT 与 ICMP 回显；每流紧凑 `64 KiB` 收发缓冲、半开连接上限与 IPv4 分片过滤，抵御本地 SYN/内存放大冲击。 |
| `core/crates/hajimi-dns` | 加密 DNS 与 Fake-IP | 原生 RFC 1035 编解码，支持 DoH / DoT / DoQ / TCP / UDP；默认启用严格加密模式（配置加密上游后绝不向明文 53 端口泄漏用户查询）、源地址与 Question 校验、TTL 上限钳制、`198.18.0.0/15` + `fd00:1a71::/64` LRU Fake-IP 池（刷新 DNS 缓存不破坏活跃 Fake-IP 映射）。 |
| `core/crates/hajimi-routing` | 无锁热重载分流引擎 | `FlatAsciiSuffixTrie` 后缀字典树、内置离线 CN GeoIP + 限深安全 MaxMind `.mmdb` 解析器、兼容 Surge/Clash 的远程 `RULE-SET` 缓存及跨平台 `PROCESS-NAME` 匹配，经 `ArcSwap` 无锁原子切换。 |
| `daemon/crates/hajimi-ipc` | 特权 IPC 协议与路径守卫 | 64 KiB 帧上限、跨平台可信安装目录白名单与文件属主/权限核验、Unix `SCM_RIGHTS` 文件描述符传递（含 `MSG_CTRUNC` 截断检查）。 |
| `daemon/crates/hajimi-daemon` | 最小权限系统守护进程 | 收敛 TUN 网卡创建、系统拆分路由与 DNS 接管；严格校验接口名、MTU 及 `198.18.0.0/15` 网段白名单；拒绝代执行用户态代理与自启写入；符号链接/重解析点防护的原子 `NetworkRollbackJournal`。 |

---

## 2. 19 种出站协议矩阵

| 序号 | 协议标识 | 核心源码模块 | 传输载体与安全实现细节 |
| :---: | :--- | :--- | :--- |
| 1 | `qveil` | `qveil.rs` | UDP QUIC 伪装 + TCP TLS 1.3 自动回退、`X25519MLKEM768` 抗量子混合密钥封装、动态端口跳跃（Port Hopping）、多路流复用与有界数据报队列 |
| 2 | `vless` | `connector.rs` + `vision_reality.rs` + `reality_tls13.rs` | VLESS v0 0.5-RTT、`xtls-rprx-vision`、强制证书链与 `CertificateVerify` 校验的 REALITY TLS 1.3（`SessionId` AES-256-GCM 注入、Chrome GREASE、`X25519MLKEM768`、Brotli 压缩证书）、8B GlobalID `XUDP` |
| 3 | `vmess` | `connector.rs` + `udp_relay.rs` | VMess AEAD 嵌套 HMAC KDF、AES-128-ECB `AuthID`、分块 AES-GCM / ChaCha20-Poly1305、`SHAKE128` 长度掩码与 `XUDP` |
| 4 | `ss` | `connector.rs` + `udp_relay.rs` | `HKDF-SHA1("ss-subkey")`、`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` TCP 分块流与逐包独立随机 Salt AEAD UDP |
| 5 | `ss2022` | `connector.rs` + `udp_relay.rs` | SIP022 `BLAKE3` 会话子密钥派生、±30s 时间戳防重放校验、AES-ECB 包头与 `XChaCha20-Poly1305` UDP 会话 |
| 6 | `ssr` | `ssr.rs` + `udp_relay.rs` | 兼容流密码、`origin` / `auth_aes128_md5` / `auth_aes128_sha1`、`plain` / 16 KiB 有界 `http_simple` / `tls1.2_ticket_auth` 混淆 |
| 7 | `trojan` | `connector.rs` + `udp_relay.rs` | `SHA224` 凭据头、TLS / WS / HTTP/2 / gRPC / XHTTP / mKCP 多载体与原生 `CMD=0x03` Trojan UDP |
| 8 | `anytls` | `anytls.rs` | AnyTLS v2 `SHA-256` 认证、可配置分段填充（消除 TLS-in-TLS 指纹）、内置 `SYN`/`PSH`/`FIN` 多路复用与 UoT v2 |
| 9 | `hysteria2` | `connector.rs` + `udp_relay.rs` | `quinn` QUIC v1/v2 (`ALPN="h3"`)、HTTP/3 `/auth` 握手、Salamander UDP 混淆、`0x401` TCP 流与有界 QUIC `DATAGRAM` UDP 会话 |
| 10 | `hysteria` | `connector.rs` + `udp_relay.rs` | Hysteria v1 QUIC 控制流认证、高速流与数据报转发 |
| 11 | `tuic` | `connector.rs` + `udp_relay.rs` | TUIC v5 UUID + Token 0-RTT 认证、原生 QUIC Stream / Datagram 双模式 UDP |
| 12 | `snell` | `snell.rs` | Snell v1~v5、RFC 9106 Argon2id 密钥派生、AES-128-GCM 偶字节交换填充、0-RTT 连接池复用与有界 `obfs=http/tls` |
| 13 | `trusttunnel` | `trusttunnel.rs` + `udp_relay.rs` | HTTP/2 Extended CONNECT 与 HTTP/1.1 回退、RFC 9298 MASQUE UDP-over-HTTP Capsule 封装 |
| 14 | `wireguard` | `wireguard.rs` | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`、AEAD 验签后提交的 RFC 6479 2048 位防重放窗口、TAI64N、内嵌 `smoltcp` 用户态三层隧道与多端点故障切换 |
| 15 | `sudoku` | `sudoku.rs` | Sudoku v0.5.2 确定性 288 组 4×4 数独字节编码、零协商填充、KIP X25519 密钥协商、AEAD 记录层与 HTTP 伪装 |
| 16 | `mieru` | `mieru.rs` | Mieru v3 2 分钟时间桶 `PBKDF2-HMAC-SHA256` 密钥轮换、可打印 ASCII Nonce 与 `XChaCha20-Poly1305` 全加密帧 |
| 17 | `ssh` | `ssh_tunnel.rs` | 纯 Rust `SSH-2.0`、`curve25519-sha256`、强制主机公钥指纹钉扎（`ssh-ed25519` SHA-256 Pin 校验）、`aes256-gcm@openssh.com`、256 KiB 有界通道与 `direct-tcpip` 转发 |
| 18 | `socks5` / `socks5-tls` | `connector.rs` + `carriers.rs` | 标准 RFC 1928/1929 用户名密码认证、`UDP ASSOCIATE` 与 TLS 加密上游 |
| 19 | `http` / `https` | `connector.rs` + `carriers.rs` | HTTP `CONNECT` 正向代理、Basic Auth 与 HTTPS TLS 隧道 |

---

## 3. 安全模型与信任边界

### 3.1 本地控制面隔离（防订阅劫持 / 防 DNS Rebinding / 防 CSRF / 防 XSS）
- **订阅权限隔离**：导入远程订阅或外部 Clash YAML / `.conf` 时，仅提取节点、策略组、规则与 `rule-providers`，**严禁覆盖本地 `external-controller`（`http_api`）、`secret`（`http_api_key`）与本地监听端口**。
- **强制回环绑定与对端核验**：REST 控制器默认绑定 `127.0.0.1:6171`；非回环配置自动降级回 `127.0.0.1`，且所有路由（含 `GET /` WebUI）均校验 TCP `peer_addr().ip().is_loopback()`。
- **鉴权与输入边界**：API 强制常量时间 `X-Key` 校验（自动密钥由操作系统 CSPRNG `OsRng` 生成 256-bit 随机值）；精确核验 `Host` 与 `Origin`；全请求 10s 超时、32 并发信号量、1 MiB 请求体上限；WebUI 注入密钥经过 JSON 序列化与 `<>&\u2028\u2029` HTML 安全转义；`/v1/profiles/current` 默认脱敏凭据字段。

### 3.2 特权守护层与 DLL 加载防护
- **客户端可信路径白名单**：`hajimi-daemon` 拒绝用户可写目录中的客户端连接，仅接受安装在系统受保护目录（Linux `/usr/bin`、`/usr/lib/hajimi*`；macOS `/Applications/*.app/Contents/MacOS` 并通过 `codesign --verify --strict` 及控制台属主核验；Windows `%ProgramFiles%`）的程序，Linux 非 root 调用走 Polkit 鉴权。
- **IPC 参数白名单与职责收敛**：`ActivateTun` 严格校验网卡名格式、MTU（`576..=9000`）及虚拟网段（限定 `198.18.0.0/15` 与 `fd00:1a71::/64`），防止篡改物理网卡或劫持系统任意 DNS；系统代理与开机自启全部收敛至普通用户态客户端执行。
- **Windows `wintun.dll` 防劫持**：拒绝从 `%LOCALAPPDATA%` 加载驱动，仅从 `%ProgramFiles%\Hajimi` 或可执行文件同目录以 `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` 加载，并在加载前强制核验官方 Wintun 0.14.1 各架构 SHA-256 摘要。

### 3.3 数据面与解析器健壮性
- **认证完整性**：REALITY 握手强制校验服务端证书链 HMAC 与 `CertificateVerify` 后方接受 `Finished`；WireGuard 先通过 AEAD 鉴别再推进防重放滑动窗口；SSH 默认要求主机密钥指纹钉扎；抗量子混合握手机制仅对明确的协议不支持错误回退，抵御 TCP RST 主动降级。
- **资源上界**：MaxMind `.mmdb` 递归限深 32 且禁止指针环；DNS 响应强制校验上游源地址与 Question 区；Gzip/Deflate/Brotli 规则集解压超限立即报错拒绝截断污染；本地入站支持 10s 握手超时与回环反射拦截。

---

## 4. 构建、测试与发布流水线

```text
hajimi-v2/
├── core/                           # 核心网络栈 Workspace (5 Crates)
├── daemon/                         # 跨平台特权守护服务 Workspace (2 Crates + 平台打包配置)
├── native-gui/                     # Hajimi-Desktop 原生 GPU 桌面客户端
├── scripts/
│   ├── build-all-platforms.sh      # macOS (.dmg) / Linux (.deb + .tar.gz) 本地一键构建与测试脚本
│   ├── build-windows-release.ps1   # Windows (x64 / arm64) 本地一键构建脚本
│   ├── windows-installer.nsi       # Windows Program Files 系统级 NSIS 安装脚本
│   └── ci/                         # CI 复用的 Wintun SHA-256 核验与三端打包脚本
├── tests/                          # C11 ABI 布局、Linux SCM_RIGHTS 与协议线级向量回归测试 + 脱敏夹具
├── .github/workflows/              # 自动化测试、静态检查与 Tag 驱动的多平台 Release 流水线
├── Makefile                        # 跨平台统一 make 入口 (all / test / test-c / fmt / clippy / audit)
├── rust-toolchain.toml             # Rust 工具链声明
├── SECURITY.md                     # 安全模型与私密漏洞上报指南
├── LICENSE                         # Apache License 2.0
└── THIRD_PARTY_NOTICES.txt         # 第三方依赖与驱动许可声明
```

- **常态 CI（Push / PR）**：自动运行 `core`、`daemon`、`native-gui` 全套单元测试、C11 ABI 与线级向量回归测试、`rustfmt`、`clippy`、`cargo-audit` 与 `gitleaks` 扫描，并构建三端安装包产物上传至 Actions Artifacts，**不会覆盖正式 Release**。
- **正式发版（Tag `v*`）**：校验 Git Tag 与 `Cargo.toml` 版本号一致且全部测试通过后，自动汇总全平台产物与 `SHA256SUMS.txt` 发布至 GitHub Release。
