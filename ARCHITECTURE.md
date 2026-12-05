# 哈基米 (Hajimi) 桌面三端跨平台重构架构设计书 (Windows / macOS / Linux — v0.5.0 全功能完整版)

本文档定义了基于原 macOS 原生客户端仓库 [yz9999/hajimi](https://github.com/yz9999/hajimi)（`v0.1.0-Build73`）向 **Windows、macOS、Linux** 桌面三端演进的完整重构架构、20 模块 1:1 迁移映射、**18 种出站协议（TCP + UDP/XUDP）+ 自定义 REALITY/ML-KEM-768 TLS 1.3 的纯 Rust 异步网络核心层**（零第三方代理核心包依赖），以及支持图形化一键提权与三端成品安装包（`.exe` / `.dmg` / `.deb`）的零信任守护体系。

## 1. 原工程痛点拆解与三端解耦目标

原仓库 [yz9999/hajimi](https://github.com/yz9999/hajimi) 采用 `Package.swift` 组织 20 个原生模块目标（`Sources/` 共 388 个源码文件、188,616 行代码），融合了 C11、C++17、Objective-C、Objective-C++ 与 Swift 五种语言，虽然在数据平面零拷贝与标准协议栈合规性上具备深厚积累，但存在三类跨平台阻碍：

* **UI 与状态栏强绑定 AppKit**：`HajimiUIComponents`、`HajimiDiagnosticsUI`、`HajimiApp` 与 `HajimiMacOSObjC` 直接依赖 macOS `NSWindow`、`NSStatusItem` 与 `NetworkExtension` 控制器，无法在 Windows 或 Linux 桌面复用。

* **核心网络运行时耦合 Apple 专属框架**：`HajimiProxyRuntime`、`HajimiCXXProtocolBridge` 与 `HajimiCore` 依赖 Objective-C++ 桥接、`Network.framework`、`Compression.framework` 及 `Security.framework`。

* **特权管理与虚拟网卡单平台固化**：`HajimiHelper` 与 `HajimiIPC` 仅覆盖 macOS `launchd`、`utun` 与 `networksetup`，缺乏对 Windows 系统服务（SCM + `wintun.dll` + WinINET）与 Linux 系统守护（`systemd` + Polkit + `/dev/net/tun` + 策略路由）的抽象。

重构工程采用严格的 **进程级最小权限隔离 + 三层正交解耦架构**：

1. **UI 控制层 (`ui/` — Dart / [Flutter](https://github.com/flutter/flutter) Desktop)**：始终以普通非特权用户态进程运行，统一承载三端桌面 8 大功能视图（概览波形、18 种协议节点策略、Clash YAML / `.conf` / URI 订阅配置、GEOIP / 远程 `RULE-SET` 分流规则、活跃连接、实时日志、Captive Portal 诊断中心、原仓迁移的 **50 款官方主题全集**）及三端系统托盘（[tray_manager](https://pub.dev/packages/tray_manager) / [window_manager](https://pub.dev/packages/window_manager)），并在首次开启特权功能时自动弹出系统原生图形化提权向导（Windows UAC `RunAs` / macOS `osascript` / Linux `pkexec`）。

2. **代理核心层 (`core/` — 纯 Rust 异步网络库 Cargo Workspace)**：严格不集成 `sing-box`、`mihomo`、`libssh2` 等外部第三方代理核心包，完全基于 `tokio`、`rustls`、`quinn`、`h2`、`smoltcp`、`fips203`、`brotli` 与 RustCrypto 实现全量 18 种出站协议的 TCP 流与 UDP/XUDP 数据报收发，导出 48 字节对齐 C-ABI 接口（`hajimi_core.h`）供 Flutter `dart:ffi` 调用，并运行 `/v1/*` 本地回环控制服务 `ExternalController`（默认 `127.0.0.1:6171`，强制常量时间 `X-Key` 校验与防重绑定/防 CSRF 保护）。

3. **系统权限与守护层 (`daemon/` — 按平台原生适配 + `--install-service` 自注册)**：将需要管理员/root 权限的 **TUN 虚拟网卡创建、系统路由与 DNS 接管、系统代理开关、开机自启** 收敛至最小攻击面的平台原生后台服务，并通过零信任 IPC 通道与非特权层通信。

## 2. 原仓库 20 模块向三层跨平台架构的完整映射

以下矩阵给出了 [yz9999/hajimi](https://github.com/yz9999/hajimi) 原有全部模块（含 `RealityTLS.swift`、`XUDP.swift`、`ClashSubscription.swift`、`CaptivePortalDetector.swift` 等细节模块）在新工程中的完整落位：

| 原仓库模块 ([yz9999/hajimi](https://github.com/yz9999/hajimi)) | 原实现语言与职责 | 重构后目标模块 | 跨平台实现方案与核心特性保留 |
| ----- | ----- | ----- | ----- |
| `HajimiDataPlaneC` | C11 零拷贝 IPv4/IPv6（RFC 8200 扩展头）/TCP/UDP 解析与校验和 | `core/crates/hajimi-dataplane` (`packet.rs`) | 纯安全 Rust 零拷贝切片视图 `IpPacketView`，无堆分配遍历扩展头，64 位累加折叠实现 RFC 1071 校验和 |
| `HajimiFlowCXX` | C++17 有界字节队列、TCP 乱序重叠合并重组、SACK、RTO 与 BDP 估算 | `core/crates/hajimi-dataplane` (`flow.rs`) | O(1) 环形游标队列 `BoundedByteQueue`（消除 `memmove`）、区间合并重组器 `TcpReassembler` 与 `BdpEstimator` |
| `HajimiNativeCore` | Swift 用户态 TUN 引擎（`NativeTunnel` / `UDPAndICMP`） | `core/crates/hajimi-dataplane` (`tun_stack.rs`) + `hajimi-core-api` (`tun_pump.rs`) | 基于 `smoltcp` `any_ip` 用户态协议栈实现透明 TCP 双向流拼接、UDP 53 端口 Fake-IP DNS 合成、**非 53 端口全锥形 UDP NAT 代理转发**与 ICMPv4 Echo 回复，自适应 macOS 4 字节 `utun` 头与 Linux/Windows 裸 L3 帧 |
| `HajimiProtocolCXX` + `NativeMux` + `XUDP` | C++17 32B SWAR WS 掩码、UCB1 评分、Swift `Mux.Cool` 与 `XUDP` | `core/crates/hajimi-protocol` (`swar_ws.rs`, `carriers.rs`, `udp_relay.rs`, `ucb1.rs`) | 4×`u64`（32 字节展开）`swar_copy_and_mask`、WebSocket / HTTP/2 / XHTTP / mKCP 流载体、8 字节非零 `GlobalID` `XUDP` 编解码与全协议出站 `AsyncUdpSession` |
| `HajimiProtocolsCXX` + `RealityTLS` + `TLS13` | C++17 全协议栈 + Swift 自定义 `REALITY` TLS 1.3 / Chrome 指纹 / ML-KEM-768 / RFC 8879 证书压缩 | `core/crates/hajimi-protocol` (`connector.rs`, `reality_tls13.rs`, `ssr.rs`, `anytls.rs`, `snell.rs`, `trusttunnel.rs`, `wireguard.rs`, `ssh_tunnel.rs`, `mieru.rs`, `sudoku.rs`) | 100% 纯 Rust 实现全部 18 种出站协议（TCP + UDP），内置 Chrome 133 GREASE + 偏移量 `39..71` `REALITY` `AES-256-GCM` `SessionId` 注入 + NIST FIPS-203 `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/info/rfc10024/)) + Brotli/Zlib `CompressedCertificate` ([RFC 8879](https://www.rfc-editor.org/info/rfc8879/)) 与 `Zeroize` 密钥擦除 |
| `HajimiCXXProtocolBridge` + `HajimiProxyRuntime` | Objective-C++ 32 KiB 批量写合并、TLS 安全下限与防环路套接字 | `core/crates/hajimi-protocol` (`batch_writer.rs`, `carriers.rs`) | `OrderedBatchWriter` 32 KiB 合并写入，`tokio-rustls` TLS 1.2/1.3 安全下限，`socket2` `SO_MARK = 0x1a71` 防环路套接字 |
| `HajimiDNS` | Swift 加密 DNS、CoW 缓存、RFC 2308 负缓存、Serve-Stale、DE-R | `core/crates/hajimi-dns` (`codec.rs`, `resolver.rs`, `wire_analyzer.rs`, `cache.rs`) | 原生 RFC 1035 编解码与异步 `UDP` / `TCP` / `DoT` / `DoH` / `DoQ` ([RFC 9250](https://www.rfc-editor.org/info/rfc9250/)) 解析器，集成 `CoWDnsQueryCache`、[RFC 2308](https://www.rfc-editor.org/info/rfc2308/) SOA 祖先核验、[RFC 9567](https://www.rfc-editor.org/info/rfc9567/) DE-R 环路阻断与 `FakeIpPool` (`198.18.0.0/15`) |
| `HajimiRoutingCXX` + `HajimiRouting` | C++17 零分配域名后缀树 + Swift 规则匹配 | `core/crates/hajimi-routing` (`suffix_trie.rs`, `geoip.rs`, `process_matcher.rs`, `engine.rs`) | `FlatAsciiSuffixTrie` 零分配后缀树、**内置离线高覆盖率 IPv4/IPv6 `GEOIP` 库 + 纯 Rust MaxMind `.mmdb` 读取器**、`RULE-SET` / `DST-PORT` 及 Win/macOS/Linux 原生 `PROCESS-NAME` 识别 |
| `HajimiRuntime` + `HajimiCore` (`ClashSubscription` / `SurgeRuleSetManager`) | Swift 会话状态机、Clash YAML 订阅、远程规则集与 `ExternalController` | `core/crates/hajimi-core-api` (`lib.rs`, `clash_yaml.rs`, `ruleset.rs`, `net_monitor.rs`, `controller.rs`, `ffi.rs`) | 多线程 `tokio` TCP+UDP 转发主引擎、**纯 Rust Clash / Clash.Meta YAML 订阅解析器**、**远程 `RULE-SET` 磁盘缓存与后台热更新**、**`CaptivePortalDetector` 门户探测与物理网卡切换重绑**、`/v1/*` 控制器与 `hajimi_core.h` C-ABI |
| `HajimiIPC` + `HajimiHelper` | Swift Unix Socket 协议、`SCM_RIGHTS` FD 传递与 root 守护进程 | `daemon/crates/hajimi-ipc` + `daemon/crates/hajimi-daemon` (`installer.rs`) | 长度前缀帧协议、不可信路径拦截、崩溃回滚日志 `NetworkRollbackJournal`、`--install-service` 三端自注册及 Win SCM / macOS `Security.framework` / Linux Polkit 守护 |
| `HajimiApp` + `HajimiUIComponents` + `HajimiDiagnosticsUI` | Objective-C 状态栏、50 款官方主题包与 AppKit 控制台 UI | `ui/` (`lib/ui/`, `lib/state/`, `lib/bridge/`, `assets/`) | [Flutter](https://github.com/flutter/flutter) 桌面端 8 栏工作台、系统托盘、首次图形化一键提权引导、Captive Portal 实时诊断面板及原仓 `hajimi-all-50-themes-pack.hajimitheme.json` 50 款主题动态切换 |

### 2.1 纯 Rust 全量 18 种出站协议（TCP + UDP/XUDP）与自定义 TLS 1.3 矩阵

| 序号 | 协议标识 | 纯 Rust 核心源码模块 | TCP 流与 UDP 数据报线缆实现细节 |
| ----- | ----- | ----- | ----- |
| 1 | `direct` / `reject` | `connector.rs` + `udp_relay.rs` | `SO_MARK=0x1a71` 防环路 TCP 直连竞速、全锥形受保护 `UdpSocket` 直连及零延迟策略阻断 |
| 2 | `ss` (Shadowsocks AEAD) | `connector.rs` + `udp_relay.rs` | `HKDF-SHA1("ss-subkey")` `AES-128/256-GCM` / `ChaCha20-Poly1305` `0x3FFF` TCP 分块流 + 逐包独立随机 Salt AEAD UDP |
| 3 | `ss2022` (SIP022) | `connector.rs` + `udp_relay.rs` | `BLAKE3` 会话子密钥 TCP 流 + 独立 AES-256-ECB 16B 包头 / `XChaCha20-Poly1305` 双向防重放 SIP022 UDP |
| 4 | `ssr` (ShadowsocksR) | `ssr.rs` + `udp_relay.rs` | `AES-128/256-CFB`、`AES-128/256-CTR`、`ChaCha20-IETF` + `origin` / `auth_aes128_md5` / `auth_aes128_sha1` + `plain` / `http_simple` + `UoT` |
| 5 | `vmess` (VMess AEAD) | `connector.rs` + `udp_relay.rs` | 递归嵌套 HMAC KDF（通过原仓 `SelfTest.cpp` #8 向量验证）、AES-128 ECB `AuthID`、AEAD 分块流、`SHAKE128` 长度掩码及 `XUDP` |
| 6 | `vless` (Vision + REALITY) | `connector.rs` + `vision_reality.rs` + `reality_tls13.rs` | VLESS v0 0.5-RTT + `xtls-rprx-vision` 拆包直通 + 真实 `REALITY` TLS 1.3（`SessionId` AES-256-GCM 注入、Chrome GREASE、`X25519MLKEM768` [RFC 10024](https://www.rfc-editor.org/info/rfc10024/)、Brotli [RFC 8879](https://www.rfc-editor.org/info/rfc8879/) 压缩证书、Ed25519 `HMAC-SHA512` 校验）+ `CMD=0x03` 8B GlobalID `XUDP` |
| 7 | `trojan` | `connector.rs` + `udp_relay.rs` | `SHA224(password)` 凭据头，`CMD=0x01` TCP 隧道与 `CMD=0x03` 原生 Trojan UDP 帧封装 |
| 8 | `hysteria` (v1) | `connector.rs` | `quinn` QUIC `ALPN="hysteria"` 控制流 v3 认证头 + `0x01` TCP 隧道流 |
| 9 | `hysteria2` | `connector.rs` + `udp_relay.rs` | `quinn` QUIC `ALPN="h3"`（支持 [RFC 9369](https://www.rfc-editor.org/info/rfc9369/) QUIC v2），HTTP/3 QPACK `POST /auth` + `0x401` TCP 流 + 原生 QUIC `DATAGRAM` UDP 会话 |
| 10 | `tuic` (v5) | `connector.rs` + `udp_relay.rs` | `quinn` QUIC `ALPN="tuic"`，`0x05 0x00` 认证 + `0x05 0x01` TCP 双向流 + `0x05 0x02` `AssocPacket` QUIC UDP 数据报 |
| 11 | `anytls` (v2) | `anytls.rs` | `SHA256(password)` 认证 + MD5 分段填充策略 + `Settings(4)` / `SYN(1)` / `PSH(2)` / `FIN(3)` / `SYNACK(7)` 多路复用帧 + `UoT` |
| 12 | `snell` (v4/v5) | `snell.rs` | Argon2id（`m=8KiB, t=3, p=1`）密钥派生 + `AES-128-GCM` 7B 帧头 + 偶数字节 `swap_padding` 混淆 |
| 13 | `trusttunnel` (MASQUE) | `trusttunnel.rs` + `udp_relay.rs` | HTTP/2 `CONNECT` 隧道 + [RFC 9298](https://www.rfc-editor.org/info/rfc9298/) `/.well-known/masque/udp/{host}/{port}/`（兼容 [RFC 9484](https://www.rfc-editor.org/info/rfc9484/)）`DATAGRAM` Capsule 流 |
| 14 | `wireguard` | `wireguard.rs` | 纯 Rust `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` Type 1/2/4 + TAI64N + [RFC 6479](https://www.rfc-editor.org/info/rfc6479/) 2048 位防重放位图 + 内嵌 `smoltcp` 用户态隧道 |
| 15 | `ssh` (SSHv2) | `ssh_tunnel.rs` | 零 C 库依赖纯 Rust `SSH-2.0`：`curve25519-sha256`、`ssh-ed25519` 指纹钉扎、`aes256-gcm@openssh.com` 与 `direct-tcpip` 转发 |
| 16 | `mieru` (v3) | `mieru.rs` | 2 分钟时间桶 `PBKDF2-HMAC-SHA256`（64 轮）会话密钥 + 24B 可打印 ASCII 隐写 Nonce + `XChaCha20-Poly1305` 分段流 |
| 17 | `sudoku` (v0.5.2) | `sudoku.rs` | 确定性 288 组 4×4 数独终盘 + O(1) 四提示符 ASCII/高熵谜题混淆表 + AEAD `RecordConn` + KIP X25519 握手 |
| 18 | `socks5` / `http` | `connector.rs` + `carriers.rs` | `socks5` / `socks5-tls` 与 `http` / `https` `CONNECT` 链式代理，叠加 `TCP`、`TLS 1.3`、`REALITY`、32B SWAR `WebSocket`、`HTTP/2`、`XHTTP/SplitHTTP`、`mKCP` 全载体 |

## 3. 系统权限守护层、一键提权与三端成品安装包体系

| 能力维度 | macOS (`Hajimi-Desktop-macOS-arm64.dmg`) | Windows (`Hajimi-Desktop-Setup-x64.exe`) | Linux (`hajimi-desktop_0.5.0_amd64.deb`) |
| ----- | ----- | ----- | ----- |
| **成品安装包与自动部署** | GitHub Actions 自动嵌入 `libhajimi_core.dylib` 与 `hajimi-daemon`、执行 `codesign` 并封装拖拽式 `.dmg` 镜像 | GitHub Actions 自动下载并 SHA-256 核验官方签名 `wintun.dll`，通过 Inno Setup 编译一键安装包 `.exe`，安装时自动注册启动 `HajimiPrivilegeService` | `scripts/build_linux_deb.py` 构建标准 `.deb` 包，`postinst` 自动启用 `hajimi-daemon.service` 并注册桌面图标与 Polkit 策略 |
| **首次图形化提权自愈** | 若未注册助手，UI 自动调用 `/usr/bin/osascript ... with administrator privileges` 弹出系统密码/触控 ID 框执行 `--install-service` | 若未运行系统服务，UI 自动通过 PowerShell `Start-Process -Verb RunAs` 弹出原生 UAC 框执行 `--install-service` | 若未启动服务，UI 自动调用 `pkexec hajimi-daemon --install-service` 弹出 GNOME/KDE Polkit 授权框 |
| **IPC 零信任鉴权** | `/var/run/hajimi-helper.sock`；`LOCAL_PEERPID` + 路径隔离 + `Security.framework` `SecCodeCheckValidityWithErrors` | `\\.\pipe\HajimiServicePipe`（SDDL DACL + `PIPE_REJECT_REMOTE_CLIENTS`）+ `WinVerifyTrust` Authenticode 签名校验 | `/run/hajimi/helper.sock`；`SO_PEERCRED` 读取内核态 `pid/uid` + `/proc/<pid>/exe` 核验 + `pkcheck` 授权校验 |
| **TUN 网卡与崩溃回滚** | `PF_SYSTEM` 创建 `utunX` 并通过 `SCM_RIGHTS` 传递 FD；`rollback_journal.json` 异常断电自动还原 `networksetup` | 安全路径 `LoadLibraryExW` 加载 `wintun.dll` 4 MiB 环形缓冲网卡；异常重启自动恢复拆分路由与 WinINET 代理 | 打开 `/dev/net/tun` 配置 `fwmark 0x1a71` 策略路由与 `resolvectl` 分流 DNS 并通过 `SCM_RIGHTS` 移交 FD |

## 4. 工程目录拓扑

```
.
├── Makefile                                    # 纯 Rust 核心、三端守护进程与 Flutter 桌面构建统一入口
├── README.md                                   # 跨平台全功能概览与快速构建手册
├── ARCHITECTURE.md                             # 架构设计、20 模块迁移与 18 协议规范设计书
├── THIRD_PARTY_NOTICES.txt                     # 原仓完整保留的开源组件声明
├── hajimi.example.conf                         # 覆盖全部 18 种协议、GEOIP 与载体的示例配置
├── .github/workflows/build-desktop-matrix.yml  # 自动内置 wintun.dll 并产出三端 .exe / .dmg / .deb 安装包的 CI 流水线
├── scripts/
│   ├── prepare_flutter_desktop.py              # 三端宿主 CMake / Podfile / Entitlements 自动幂等补丁脚本
│   └── build_linux_deb.py                      # Debian/Ubuntu .deb 安装包自动构建脚本
├── core/                                       # 纯 Rust 异步代理核心 Cargo Workspace (零第三方核心包)
│   ├── crates/hajimi-dataplane/                # 零拷贝 IPv4/IPv6、环形队列、TCP 重组、smoltcp 全端口 TCP/UDP TUN 栈
│   ├── crates/hajimi-protocol/                 # 18 种出站协议、XUDP/UDP 引擎、REALITY+ML-KEM-768+Brotli TLS 1.3、6 类流载体
│   ├── crates/hajimi-dns/                      # RFC 1035 编解码、DoH/DoT/DoQ 真实收发、CoW 缓存、Fake-IP 池
│   ├── crates/hajimi-routing/                  # 零分配后缀树、内置离线+MMDB GEOIP、RULE-SET、三端 PROCESS-NAME 识别
│   └── crates/hajimi-core-api/                 # TCP+UDP 转发引擎、Clash YAML 解析器、远程规则集热更新、Captive Portal 监控、C-ABI
├── daemon/                                     # 三端系统权限守护层 Cargo Workspace
│   ├── crates/hajimi-ipc/                      # 长度前缀帧协议、SCM_RIGHTS FD 传递、不可信路径零信任拦截器
│   ├── crates/hajimi-daemon/                   # --install-service 自安装 + 崩溃回滚日志 + Win SCM / macOS Security / Linux Polkit
│   └── packaging/                              # Windows Inno Setup (.iss)、launchd plist、systemd 单元与 Polkit 策略
├── ui/                                         # Dart / Flutter 桌面三端全功能控制层 (8 视图 + 托盘 + 50 款官方主题 + 自动提权)
└── tests/
    └── c_abi_and_algorithms_test.c             # C11 ABI 内存布局 (48B)、RFC 1071 校验和与 32B SWAR 掩码回归测试
```

## 参考来源

1. 原项目源码仓库与技术规范：[yz9999/hajimi - GitHub](https://github.com/yz9999/hajimi)

2. 跨平台桌面 UI 框架与托盘窗口插件：[flutter/flutter - GitHub](https://github.com/flutter/flutter)、[tray_manager - pub.dev](https://pub.dev/packages/tray_manager)、[window_manager - pub.dev](https://pub.dev/packages/window_manager)

3. 协议栈遵循的 IETF 核心标准：[RFC 10024 (Hybrid PQ TLS)](https://www.rfc-editor.org/info/rfc10024/)、[RFC 9369 (QUIC v2)](https://www.rfc-editor.org/info/rfc9369/)、[RFC 9250 (DNS over QUIC)](https://www.rfc-editor.org/info/rfc9250/)、[RFC 9298 (Proxying UDP in HTTP / MASQUE)](https://www.rfc-editor.org/info/rfc9298/)、[RFC 9484 (Proxying IP in HTTP)](https://www.rfc-editor.org/info/rfc9484/)、[RFC 6479 (IPsec Anti-Replay Window)](https://www.rfc-editor.org/info/rfc6479/)、[RFC 8879 (TLS Cert Compression)](https://www.rfc-editor.org/info/rfc8879/)、[RFC 2308 (DNS Negative Caching)](https://www.rfc-editor.org/info/rfc2308/)、[RFC 9567 (DNS Error Reporting)](https://www.rfc-editor.org/info/rfc9567/)