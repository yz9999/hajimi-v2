# Hajimi Desktop v2（v0.9.4）全项目审计与优化完善方案

> 审计日期：2026-12-08　｜　审计方式：**静态代码审计**（本机无 Rust 工具链，未编译/未运行测试）　｜　覆盖范围：`core/`、`daemon/`、`native-gui/`、`scripts/`、`.github/`、`tests/`、文档与打包
>
> 行号基于当前源码快照；所有"高"级结论均经二次抽查确认。

---

## 0. 执行摘要

Hajimi v2 是一个工程量相当可观的纯 Rust 代理客户端（约 **8 万行 Rust**，19 种协议、用户态 TUN、加密 DNS、egui 原生 GUI、三端特权守护进程）。底层协议实现整体质量不错：线级长度普遍有上限、关键比较使用 `subtle::ct_eq`、临时密钥普遍 `zeroize`、默认开启 TLS 校验、下载有体积/跳转上限。

但项目当前存在 **三类系统性问题**，必须在下一个版本前解决：

| # | 问题类别 | 一句话结论 | 影响 |
|---|---|---|---|
| 1 | **本地提权 / 特权边界失效** | 守护进程 IPC 的"零信任鉴权"在三端都**放行任意本地用户**（uid 500–65534 直接通过；Windows 签名校验默认关闭）；GUI 从**用户可写目录**加载 `wintun.dll` / 安装守护二进制 | 任意本地进程可接管全机流量、劫持 DNS、写 root 自启动、DLL 劫持提权 |
| 2 | **控制面可被远程配置接管** | 订阅可改写 `external-controller` 与 `secret`；`GET /` 不鉴权直接把密钥嵌入 HTML；密钥嵌入存在 XSS | 一份恶意订阅 → 控制器暴露到局域网 → 密钥泄露 → 全面控制 |
| 3 | **协议认证缺陷** | REALITY 收到 Finished 即视为成功（可跳过证书 HMAC 校验）；WireGuard 防重放窗口在 AEAD 验证前更新；SSH 无 pin 时接受任意主机密钥 | 中间人攻击、隧道被单包打死、SSH 密码被窃取 |

此外还有：**测试夹具中提交了疑似真实服务器凭据**、CI 每次 push 都会覆盖正式 Release、文档（ARCHITECTURE.md / Makefile / Inno 安装器）大量停留在已废弃的 Flutter 时代、三个独立 Cargo workspace、多个 4000+ 行的"上帝文件"。

### 健康度评分

| 维度 | 评分 | 说明 |
|---|:-:|---|
| 协议实现正确性 | ★★★★☆ | 线级实现扎实，个别认证/重放问题 |
| 安全性（特权/控制面） | ★☆☆☆☆ | 多个可组合利用的高危问题 |
| 性能 | ★★★☆☆ | TUN 每流 1 MiB 预分配、每包 spawn/加锁、AEAD 每包重建 |
| 可维护性 | ★★☆☆☆ | 5 个文件 >3500 行，重复代码多，三套 workspace |
| 工程化（CI/发布/文档） | ★★☆☆☆ | 无测试/lint 门禁、未签名、文档严重过期 |
| 测试 | ★★★☆☆ | 回归测试不少，但缺控制器/FFI/fuzz，部分依赖真实网络 |

---

## 1. 项目度量

### 1.1 代码规模（Top 15）

| 文件 | 行数 | 非测试 unwrap/expect | unsafe |
|---|--:|--:|--:|
| `core/.../hajimi-core-api/src/lib.rs` | 5027 | ~89 | 8 |
| `core/.../hajimi-protocol/src/connector.rs` | 4291 | 30 | 0 |
| `core/.../hajimi-protocol/src/snell.rs` | 4032 | 23 | 0 |
| `native-gui/src/pages/proxies.rs` | 3706 | 27 | 3 |
| `core/.../hajimi-protocol/src/sudoku.rs` | 3688 | 18 | 0 |
| `core/.../hajimi-protocol/src/qveil.rs` | 3541 | 3 | 0 |
| `core/.../hajimi-protocol/src/udp_relay.rs` | 2833 | 20 | 0 |
| `core/.../hajimi-protocol/src/wireguard.rs` | 2234 | 13 | 0 |
| `core/.../hajimi-protocol/src/carriers.rs` | 2005 | 13 | 2 |
| `native-gui/src/app.rs` | 2002 | 0 | 0 |
| `core/.../hajimi-core-api/src/tun_pump.rs` | 1857 | 0 | 33 |
| `core/.../hajimi-protocol/src/reality_tls13.rs` | 1536 | 15 | 0 |
| `core/.../hajimi-protocol/src/trusttunnel.rs` | 1471 | 0 | 0 |
| `core/.../hajimi-core-api/src/config.rs` | 1406 | 1 | 0 |
| `core/.../hajimi-protocol/src/mieru.rs` | 1362 | 20 | 0 |

- 协议 crate 非测试代码中 `unwrap/expect` 共约 178 处，绝大多数为内部不变量（定长 key `new_from_slice().unwrap()` 等），**未发现可由网络输入直接触发的 panic**。
- `unsafe` 集中在 FFI（`tun_pump.rs`、`ffi.rs`、`wintun_loader.rs`、`windows.rs`、`process_matcher.rs`），结构体布局已核对基本正确。

### 1.2 仓库结构现状

```text
hajimi-v2-main/
├── core/        Cargo workspace #1（5 crates，独立 Cargo.lock / target）
├── daemon/      Cargo workspace #2（2 crates，独立 Cargo.lock / target）
├── native-gui/  独立 package #3（path 依赖 core，重复编译）
├── ui/assets/   仅剩图标/主题/重复的 ThirdPartyNotices（Flutter 残留目录）
├── scripts/     含已废弃 prepare_flutter_desktop.py
├── tests/       3 个 C 测试，仅 1 个被 Makefile 引用；fixtures 含真实凭据
└── 缺失：LICENSE、rust-toolchain.toml、SECURITY.md、CHANGELOG.md、deny.toml
```

---

## 2. 🔴 P0 紧急问题（发布阻断级）

> 以下问题可单独或组合利用，**建议在修复前暂停分发安装包**。

### P0-1 守护进程 IPC 放行任意本地用户
- **证据**
  - [linux.rs:111](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/linux.rs#L111)：`if uid == 0 || (500..65534).contains(&uid) { return Ok(()); }` —— 后面的 `pkcheck` 对普通用户永远不会执行。
  - [macos.rs:58](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/macos.rs#L58)：同样按 uid 范围放行；全仓库**不存在** `SecCodeCheckValidity` 调用（与 ARCHITECTURE.md 宣称不符）。
  - [windows.rs:283](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/windows.rs#L283)：Authenticode 校验仅在 `HAJIMI_STRICT_AUTHENTICODE=1` 时执行；执行时也只验证"有任意有效签名"，不校验发布者（微软签名的 `powershell.exe` 即可通过）。
  - [hajimi-ipc/lib.rs:83-112](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-ipc/src/lib.rs#L83-L112)：路径"隔离"是**黑名单**（仅拒 `/tmp`、`%TEMP%` 等），放在 `~/` 或 `Downloads` 即可绕过。
  - `HAJIMI_ALLOW_UNSIGNED_DEV` 环境变量后门存在于生产代码。
- **后果**：任意本地用户可获取 TUN fd（嗅探/篡改所有用户流量）、修改系统 DNS、写入 root 自启动项。
- **修复**
  1. Linux：所有非 root 请求强制 polkit（D-Bus `CheckAuthorization`），并限定 active session；删除 uid 范围放行。
  2. macOS：用 `audit_token` → `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity`，requirement 固定 `anchor apple generic and certificate leaf[subject.OU] = "<TeamID>" and identifier "<bundle-id>"`。
  3. Windows：默认强制签名校验，比对签名者证书指纹（`WTHelperProvDataFromStateData`）；用进程句柄而非路径校验以避免 TOCTOU。
  4. 路径校验改为**白名单**（精确安装路径 + 文件属主为 root/TrustedInstaller + 父目录不可被普通用户写）。
  5. 删除所有 `HAJIMI_ALLOW_UNSIGNED_DEV` / `HAJIMI_STRICT_AUTHENTICODE` 类开关，改为 `#[cfg(debug_assertions)]`。

### P0-2 IPC 参数未校验 → DNS 劫持 / 网卡篡改 / 自启动注入
- `dns_hijack_ip`、`ipv4_cidr`、`interface_name`、`app_executable` 原样传入 `resolvectl` / `networksetup` / `netsh` / `ip` / TUNSETIFF / plist / `.desktop`（[linux.rs:79-83, 222, 248, 301-304](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/linux.rs#L222)、[macos.rs:296, 340-358](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/macos.rs#L340-L358)、[windows.rs:343-377](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/daemon/crates/hajimi-daemon/src/platform/windows.rs#L343-L377)）。
  - 传入 `"Ethernet"` / `"Wi-Fi"` 可把物理网卡改成 198.18.0.1；传入他人 tun 名可在 deactivate 时 `ip link del` 掉别人的 VPN。
  - `SetAutoStart` 以 root 身份写 `/root/.config/autostart` 与 `/var/root/Library/LaunchAgents`，内容未转义。
- **修复**：IP/CIDR 用 `IpAddr`/`ipnet` 解析并限定 `198.18.0.0/15`、`fd00:1a71::/64`；接口名由服务端决定或正则白名单 `^(hajimi|utun)\d{0,3}$`；**从守护进程中移除 SetAutoStart / SetSystemProxy**（这些是用户态设置，以 SYSTEM/root 执行本身也是错的——见 P1-D3）。

### P0-3 GUI 整体提权 + 从用户可写目录加载 DLL / 安装守护进程
- Windows：[platform.rs:424-451](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/native-gui/src/platform.rs#L424-L451) 用 `ShellExecuteW("runas")` 以管理员重启**整个 GUI**；[tun_pump.rs:1357-1371, 1415](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/tun_pump.rs#L1357-L1415) 按 exe 目录 → `%LOCALAPPDATA%\Hajimi` → ProgramFiles 顺序加载 `wintun.dll`，唯一校验是 `len() > 100_000`；释放 DLL 时只比较文件长度（[platform.rs:301-332](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/native-gui/src/platform.rs#L301-L332)）。
- Linux/macOS：[platform.rs:350-365](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/native-gui/src/platform.rs#L350-L365) 会从 `~/.config/Hajimi` 等用户目录找到 `hajimi-daemon` 并以 `pkexec`/`osascript` **安装为永久 root 服务**；macOS `osascript` 仅转义 `\` 与 `"`，存在 root shell 命令注入（[platform.rs:376-378](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/native-gui/src/platform.rs#L376-L378)）。
- **修复**
  1. 架构上回归"**GUI 永不提权，TUN 由已安装的系统服务负责**"（README/ARCHITECTURE 的原始设计）。
  2. 特权二进制/DLL 只从管理员专属目录加载（`%ProgramFiles%\Hajimi`、`/usr/lib/hajimi`、`.app` bundle 内 `Contents/Library/LaunchServices`）。
  3. `LoadLibraryExW(abs_path, LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_REQUIRE_SIGNED_TARGET)` + WinVerifyTrust（发布者 WireGuard LLC）+ SHA-256 固定值。
  4. macOS 改用 `SMAppService`（macOS 13+）注册 helper；如保留 osascript，使用 `quoted form of`。
  5. 所有"是否需要刷新"比较一律改为 SHA-256。

### P0-4 控制面接管链：订阅 → 控制器暴露 → 密钥泄露 / XSS
- [clash_yaml.rs:428-436](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/clash_yaml.rs#L428-L436)：订阅中的 `external-controller`、`secret` 直接写入 `general.http_api` / `http_api_key`，DNS 上游等全部 general 配置同样可被订阅覆盖。
- [controller.rs:206-229](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/controller.rs#L206-L229)：`GET /` **不校验 X-Key**，直接 `render_control_center_html(&guard.raw_key_str)`；Host 校验只看请求头（可伪造），Host 为空时放行。
- [webui.rs:6, 187](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/webui.rs#L187)：密钥仅做 JS 单引号转义后嵌入 `<script>`，`</script><script>…` 即可 XSS。
- [controller.rs:122-128](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/controller.rs#L122-L128)：自动生成的密钥 = `blake3(pid + nanos)`，可预测。
- `/v1/profiles/current` 返回所有节点明文凭据（[lib.rs:4346-4355](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-core-api/src/lib.rs#L4346-L4355)）。
- **修复**
  1. 远程/订阅导入**只取 proxies / groups / rules / rule-providers**，本地 `http_api`、`secret`、DNS、监听端口一律保留。
  2. 控制器默认仅允许绑定回环；非回环需 GUI 显式开关 + 二次确认。
  3. 所有路由（含 `/`）检查 `peer_addr().ip().is_loopback()`；密钥不再嵌入 HTML，改为 WebUI 登录输入或一次性 token。
  4. 密钥用 `OsRng` 生成 32 字节；嵌入任何 HTML 前使用 `serde_json::to_string` 并转义 `<>&\u2028\u2029`。
  5. 凭据接口默认脱敏。

### P0-5 协议认证缺陷
| ID | 位置 | 问题 | 修复 |
|---|---|---|---|
| REALITY 认证绕过 | [reality_tls13.rs:1059-1068](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-protocol/src/reality_tls13.rs#L1059-L1068) | 收到合法 Finished 即 `server_finished_ok = true`，**不要求先出现并验证 Certificate(11/25)+CertificateVerify(15)**；中间人自行做 ECDH 后直接发 EE+Finished 即可通过 | 增加 `cert_verified` 标志，仅 CertVerify 成功后置真；Finished 前 `!cert_verified` 即失败 |
| WireGuard 重放窗口污染 | [wireguard.rs:424-431](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-protocol/src/wireguard.rs#L424-L431)、1134-1137 | `replay.accept(counter)` 在 AEAD 解密**之前**更新窗口；伪造一个 counter≈2⁶⁰ 的包即可让后续合法包全部被丢弃；失败后还把包喂给 `prev_wg` 污染旧会话 | 拆为 `check()`（只读）→ 解密 → `commit()` |
| SSH 无 pin 接受任意主机密钥 | [ssh_tunnel.rs:264-267](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/core/crates/hajimi-protocol/src/ssh_tunnel.rs#L264-L267) | `expected_host_key_pin` 为空时直接 `Ok(())`，随后用密码认证 → 中间人可窃取密码 | pin 必填，或 TOFU 持久化 + 首次确认；无 pin 时拒绝 password 认证 |
| 本地入站无认证/反射绕过 | `inbound_server.rs:128, 138-143, 187-197` | SOCKS5/HTTP 入站固定 NO-AUTH，可绑定 0.0.0.0 成为开放代理；反射防护只拦 IP 字面量，`localhost`/`*.nip.io` 可绕过；UDP ASSOCIATE 不校验目标 | 非回环绑定强制 RFC1929/Proxy-Authorization（`inbound.rs` 已有 `validate_rfc1929_credentials` 但未调用）；解析后再校验 IP |

### P0-6 仓库内泄露的真实凭据
- `tests/fixtures/hajimi-all-nodes.conf`、`tests/fixtures/hajimi-clash-meta.yaml`：注释明确标注真实公网服务器 IPv4/IPv6（`47.129.x.x` / `2406:da18:…`），SS / SS2022 / Snell / VMess 等凭据明文。
- `native-gui/src/pages/proxies.rs:3653`：测试中硬编码完整 `qveil://<密钥>@18.143.x.x:31403?...` 分享链接。
- **修复**：**立即轮换上述服务器全部凭据**；夹具改用 `192.0.2.0/24`、`2001:db8::/32`、`example.net` 和假密钥；真实端到端测试通过 `HAJIMI_TEST_*` 环境变量注入；若仓库曾公开，用 `git filter-repo` 清理历史；CI 加 `gitleaks`。

### P0-7 CI 每次 push 覆盖正式 Release
- [build-desktop-matrix.yml:4-5](file:///c:/Users/云龙/Downloads/hajimi-v2-main/hajimi-v2-main/.github/workflows/build-desktop-matrix.yml#L4-L5)：`push: branches: [main]` 触发；Win/Linux job 要求 `inputs.include_win_linux == 'true'`，push 时被跳过；`publish_release != 'false'` 在 push 时为真 → **每次 push 都用仅含 macOS 产物的构建重建 `v0.9.4` tag**。
- `include_arm64` 输入被引用但未定义（:195）。
- **修复**：发布仅在 `push: tags: ['v*']` 或手动 dispatch 时执行；版本取自 `github.ref_name` / `Cargo.toml`。

---

## 3. 🟠 P1 重要问题（按模块）

### 3.1 守护进程 `daemon/`

| ID | 问题 | 位置 | 修复 |
|---|---|---|---|
| D1 | 命名管道 SDDL `(A;;GRGW;;;AU)` 含 `FILE_CREATE_PIPE_INSTANCE`，且无 `FILE_FLAG_FIRST_PIPE_INSTANCE` → 服务崩溃重启窗口（2s）内可抢注管道 | `windows.rs:496, 519-528` | SDDL 用显式掩码 `0x0012019b`；首实例加 `FIRST_PIPE_INSTANCE`；客户端 `SECURITY_IDENTIFICATION` + `GetNamedPipeServerProcessId` 校验 |
| D2 | IPC 单线程串行 accept + `read_exact` 无超时；任意用户连上不发数据即可冻结守护进程 | `main.rs:73-84, 154-157`、`windows.rs:534-546` | 每连接超时 2s、独立任务、并发上限 |
| D3 | Windows SetSystemProxy/AutoStart 写 SYSTEM 的 HKCU，Linux gsettings 以 root 执行 → 功能失效 | `windows.rs:297, 428`、`linux.rs:149-188` | 从守护进程删除用户级设置，交给 GUI |
| D4 | `C:\ProgramData\Hajimi\rollback_journal.json` 目录可被普通用户预建 + junction → SYSTEM 任意文件覆盖 | `journal.rs:19, 35-39` | 安装时建目录并收紧 ACL；拒绝 reparse point；临时文件 + 原子 rename |
| D5 | Windows 守护进程 TUN 无收包泵（`try_recv`/`send` 为 dead_code），激活即把默认路由导入黑洞 | `wintun_loader.rs:166-199`、`windows.rs:370-377` | 接入真实客户端前禁用该 IPC，或补全泵 |
| D6 | 服务 `binPath` 未加引号（Unquoted Service Path）；安装器信任 `%ProgramFiles%` 环境变量；`fs::copy` 错误被吞；DLL 仅比长度 | `installer.rs:71-111` | `CreateServiceW` + 带引号路径；`SHGetKnownFolderPath`；哈希校验 |
| D7 | macOS 把 `/var/run` 改为 0755，socket 0666；launchd plist 与 installer 生成的 plist 不一致 | `main.rs:133-140`、`packaging/macos/*.plist` | 使用 `/var/run/hajimi/` 子目录或 launchd socket activation |
| D8 | "崩溃回滚"不是真回滚：`previous_dns_servers` 从未填充，恢复时 DNS 设为 Empty；非原子写；Linux deactivate 删除所有 8990/8995/9000 优先级规则（含其他软件） | `journal.rs:10`、`macos.rs:327`、`linux.rs:265-282` | 激活前快照原值；原子写；按记录逐条撤销 |
| D9 | `installer.rs` 生成的 systemd unit 缺少 `packaging/linux/hajimi-daemon.service` 中的 `ProtectSystem=strict` 等沙箱项 | `installer.rs:211-229` | 统一使用打包目录中的 unit 模板 |
| D10 | `recv_fd` 未检查 `MSG_CTRUNC` / fd 数量 | `hajimi-ipc` | 检查 `msg_flags` 与 `cmsg_len`，多余 fd 关闭 |

### 3.2 核心运行时 `hajimi-core-api` / `dataplane` / `dns` / `routing`

| ID | 问题 | 位置 | 修复 |
|---|---|---|---|
| C1 | **DNS 明文回退泄露**：加密上游失败后依次对 223.5.5.5/119.29.29.29/1.1.1.1/8.8.8.8 明文查询；默认上游混排明文 | `resolver.rs:422-456`、`lib.rs:999` | 新增 `strict_encrypted_dns`（默认开启）；bootstrap 只解析 DoH 主机名 |
| C2 | **TUN 每流 SYN 即分配 2×512 KiB**，768 流上限 ≈ 768 MiB；每个 SYN 线性扫描全部流 | `tun_stack.rs:21-22, 296-305` | 初始 16–64 KiB 按需扩容 / ESTABLISHED 后分配；HashMap 索引；半开连接单独上限 |
| C3 | mmdb 解析器 pointer/map 递归无深度限制 → 恶意 mmdb 栈溢出；节点计算 `(node - node_count) - 16` 可下溢 | `geoip.rs:208, 284-288, 320-418` | `depth ≤ 32`；禁止 pointer→pointer；`checked_*` 运算 |
| C4 | FFI 无 `catch_unwind`，内部 `rt.block_on`，宿主在 tokio 线程调用即 panic→abort；持锁 block_on | `ffi.rs` 全部、`lib.rs:1081, 4374-4418` | 每个 `extern "C"` 包 `catch_unwind`；`rt.enter()` 替代 `block_on`；先 clone handle 再释放锁 |
| C5 | FFI 语义错误：`attach_tun_fd` 恒返回 0；遥测 `active_udp_flows=0`、`pqc_active_sessions=active_tcp` 为假数据 | `ffi.rs:43-46, 141-156`、`lib.rs:4367-4398` | 返回真实错误码；遥测改为真实计数或在头文件注明 |
| C6 | 控制器无请求超时/并发上限（slowloris）；body >1 MiB 被静默截断后按 `{}` 处理，`/v1/profiles/reload` 返回成功却未执行 | `controller.rs:134-204, 246, 326` | `timeout(10s)` + `Semaphore(32)`；413/400 明确返回 |
| C7 | CSRF/Origin 检查可绕过：`starts_with("http://localhost")` 匹配 `localhost.evil.com`；缺 Content-Type 视为合法 | `controller.rs:72-93` | 解析 origin 后精确比较；POST 强制 `application/json` |
| C8 | DNS 应答不校验源地址与 question（只比 TxID，DoH/DoQ 连 TxID 都不比）→ 缓存投毒 | `resolver.rs:531-539, 589-592`、`codec.rs:83-200` | 校验 `src == upstream` 与 `qname/qtype` |
| C9 | 正缓存 TTL 无上限（+3600s serve-stale） | `codec.rs:144`、`cache.rs:81` | `clamp(1, 86400)`；stale 窗口可配置 |
| C10 | `flush_dns` 连带重建 Fake-IP 池；网络切换（15s 检测）也会触发 → 已缓存的 198.18.x 失效 | `resolver.rs:373-377`、`lib.rs:1171, 4357` | 拆分 flush；Fake-IP 独立生命周期 |
| C11 | Fake-IP 池 `% 131_000` 顺序回绕覆盖活跃条目；外层 Mutex 内再套 2 把 RwLock；IP 字面量 qname 递归无深度限制 | `happy_eyeballs.rs:65-84`、`resolver.rs:391` | LRU 淘汰；单锁；拒绝 IP 字面量 |
| C12 | 订阅/规则集下载无 SSRF 防护（不拒私网/链路本地）；解压超限静默截断后仍接受 | `ruleset.rs:138-143, 258-283, 483` | 解析后拒绝 RFC1918/169.254/::1/fc00::/7；超限报错 |
| C13 | 每个 SOCKS5 UDP 包 `tokio::spawn` + `format!` + 全局 `tokio::Mutex` NAT 表；每包同步扫描 `/proc/*/fd` 查进程（即使无 PROCESS-NAME 规则） | `lib.rs:1103-1108, 1437, 2067, 2174-2258`、`process_matcher.rs:38-160` | 每会话一个任务 + channel；DashMap；仅存在进程规则时 `spawn_blocking` 查询 |
| C14 | UDP 拨号用 `Notify::notify_waiters()` 丢唤醒（等待 2.5s 后丢包）；NAT 满 512 时随机淘汰；被淘汰会话 45s 后 `remove(key)` 误删同 key 新会话 | `lib.rs:2191-2254` | `OnceCell`/`watch`；LRU；`Arc::ptr_eq` 守卫 |
| C15 | DoQ 每次查询重建 RootCertStore/ClientConfig/Endpoint 并完整握手 | `resolver.rs:682-738` | 按 `(addr, sni)` 缓存连接 |
| C16 | 持 `compiled_rulesets.write()` 读盘解析；async 中 `std::fs::write` 10 MB mmdb；`ruleset_cache_path` 每次 `create_dir_all` | `lib.rs:2433-2506`、`ruleset.rs:574-592` | 锁外解析；`spawn_blocking`/`tokio::fs` |
| C17 | `pending_dns` 队列无上限；IPv4 非首分片被当作 L4 解析 | `tun_stack.rs:355, 407, 445` | 上限 1024；非首片丢弃/透传 |
| C18 | 手写 YAML 解析器静默错解：不支持锚点/合并 (`& * <<`)、块标量 (`| >`)、`\n`/`\u` 转义、多文档；未引号撇号影响注释剥离 | `clash_yaml.rs:148, 163-172` | 换 `serde_yaml`/`saphyr`，或遇不支持语法时明确报错 |

### 3.3 协议层 `hajimi-protocol`

| ID | 问题 | 位置 | 修复 |
|---|---|---|---|
| P1 | PQC 可主动降级：任意错误都以 `pqc=false` 重拨，攻击者 RST 一次即降为纯 X25519 | `connector.rs:1032-1047` | 仅对明确 `unsupported_group`/HRR 降级；`PqcPolicy::True` 禁止降级；缓存节点能力 |
| P2 | SS2022 服务端不校验时间戳、无 salt 去重；UDP 无 packet_id 滑动窗口 | `connector.rs:2402-2413`、`udp_relay.rs:474-549` | ±30s 窗口 + 60s salt LRU；UDP 每 session replay window |
| P3 | SS2022 PSK 非法时静默 `blake3(secret)` 当 key；多段 iPSK/EIH 被忽略 | `connector.rs:2068-2079` | 严格校验 base64 长度；实现或明确拒绝 EIH |
| P4 | UDP ASSOCIATE 在无 udp_handler 时**直连泄漏**；`client_udp_addr` 可被任意本地包劫持 | `inbound_server.rs:170-197` | 无 handler 拒绝 CMD 0x03；锁定源 IP |
| P5 | 入站握手无超时 | `inbound_server.rs:121-136, 286-298` | `timeout(10s)` |
| P6 | SSH 解码缓冲无上限 + O(n²) drain；simple-obfs 头部剥离无上限 + O(n²) 扫描 | `ssh_tunnel.rs:625-635`、`snell.rs:700-706`、`ssr.rs:701-707` | `plen ≤ 262144`；16 KB 上限 + 增量扫描；BytesMut |
| P7 | QUIC demux 使用 `unbounded_channel` | `udp_relay.rs:1038-1063`、`qveil.rs:2164, 2876` | `channel(1024)` + `try_send` 丢包 |
| P8 | QUIC 连接池无 single-flight：并发重复握手、后者覆盖前者；每次重建 ClientConfig/Endpoint | `connector.rs:3158-3469, 3752-3855` | 复用 `trusttunnel.rs:1012` 已有的 per-key dial lock；缓存 `Arc<QuicClientConfig>` |
| P9 | `fwmark` 硬编码 `0x1a71`，忽略用户配置 | `connector.rs:2790, 2923` | 透传 `self.fwmark` |
| P10 | Salamander/Hy1 通过用户态 loopback 中继（每包 +2 syscall +1 拷贝；120s 空闲退出） | `connector.rs:2780-2835` | 实现 `quinn::AsyncUdpSocket` 包装器原地混淆 |
| P11 | 每条 TLS 记录 / 每个 SS2022 UDP 包重建 AEAD key schedule | `reality_tls13.rs:281-296`、`udp_relay.rs:365-455` | 会话级缓存 cipher |
| P12 | skip-verify 实现三份重复；skip 时把 IP SNI 改成 `"localhost"`；缺少证书指纹 pin 替代方案 | `carriers.rs:276-339`、`connector.rs:879-883, 1101-1110, 2890-2996, 3171-3184` | 统一 `tls_config(skip, alpn, pin)` 工厂；支持 `pin-sha256`；skip 时 warn |

---

## 4. 🟡 P2 改进项

### 4.1 GUI `native-gui/`
| 问题 | 位置 | 建议 |
|---|---|---|
| UI 线程阻塞：文件对话框（同步 spawn zenity/osascript）、macOS 串行多次 `networksetup`、`reg.exe`、大文件导入解析都在 `update()` 中 | `app.rs:452, 800, 1331-1349, 1441, 1470, 1488, 1561` | 移到后台线程，复用现有 `Arc<Mutex<Option<T>>>` 结果槽；用 `rfd::AsyncFileDialog` |
| 配置写入非原子且失败静默（约 15 处 `let _ = fs::write`）；同一 `hajimi.conf` 交替写入 JSON / YAML / Surge；`find("[Rule]")` 字符串插入规则 | `app.rs:147-1160` | 临时文件 + rename；失败提示用户；统一规范格式 `profile.json`，原始订阅单独存放 |
| 含密钥配置明文存储、Unix 默认 0644；找不到数据目录时回退到**共享 temp** | `platform.rs:42-56` | 目录 0700 / 文件 0600；禁止回退 temp；订阅 token 存入系统 keyring |
| 崩溃/被杀/UAC 重启后系统代理残留指向 127.0.0.1:7890 → 用户断网 | `app.rs:559-563, 1993-2000` | 启动时检测并清理孤儿代理；panic hook；修改前保存原值 |
| 无障碍：eframe 未启用 `accesskit`；自绘标题栏 | `Cargo.toml`、`main.rs:86` | 启用 `accesskit`；补 `widget_info`；提供原生标题栏选项 |
| i18n 缺失：中文字面量 500+ 处，测试断言中文 label | `pages/*`、`main.rs:125-163` | 引入 `rust-i18n`/`fluent`，测试断言 key |
| MSVC 构建无图标/版本信息/manifest（`build.rs` 仅处理 `windows-gnu`）；`embed-win-bundle` 缺环境变量时 `env!` 报错晦涩 | `build.rs:9`、`platform.rs:12` | `winresource`/`embed-resource`；build.rs 中显式检查并给出清晰错误 |
| 持 `banner_msg` 锁渲染 footer；`msyh.ttf` 不存在（实为 `.ttc`）且同步读 ~20 MB 字体 | `app.rs:114, 1393` | clone 后释放锁；修正字体路径并懒加载 |

### 4.2 工程化 / CI / 发布
| 问题 | 建议 |
|---|---|
| CI 只有 `cargo build`：无 test、fmt、clippy、audit、deny，无 `--locked` | 新增 `lint-test` job：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --locked`、`rustsec/audit-check`、`cargo deny check` |
| 安装器构建失败被吞（`$global:LASTEXITCODE = 0`） | 删除重置；显式 `choco install nsis` |
| Actions 未固定 SHA；全局 `contents: write`；无 `rust-toolchain.toml`、无 `rust-version` | 固定 commit SHA + Dependabot；全局 `contents: read`，仅 publish job 提权；新增 `rust-toolchain.toml` |
| 产物未签名：Windows 无 Authenticode；macOS 仅 ad-hoc，无 notarize；SHA256SUMS 未签名 | signtool / Azure Trusted Signing；Developer ID + notarytool；cosign/minisign 或 GitHub artifact attestations |
| wintun.dll 校验不一致（仓库内 dll 只验 PE 头；arm64 下载不验哈希） | 每架构 SHA-256 常量，统一校验（当前仓库 dll：Authenticode Valid） |
| 构建不可复现 | `SOURCE_DATE_EPOCH`、`--remap-path-prefix`、`--locked` |
| 两个 Windows 安装器互相矛盾：Inno `.iss` 仍为 "Flutter UI / 0.5.0 / hajimi_desktop_ui.exe"（已失效）；NSIS 装到 `%LOCALAPPDATA%`、不注册服务、无卸载注册表项 | 二选一（推荐 Inno：支持服务注册与 Program Files 安装），版本由构建注入 |
| `build-macos-app.sh` 路径错误、不打包 daemon、Bundle ID 与 CI 不一致 | 删除，统一走 `build-all-platforms.sh` |
| 版本号在 10+ 处手写（iss 仍为 0.5.0） | `Cargo.toml` 唯一来源；`env!("CARGO_PKG_VERSION")`；`cargo metadata` 供脚本读取 |

### 4.3 仓库与文档
| 问题 | 建议 |
|---|---|
| **无 LICENSE 文件**（README/Cargo 声明 Apache-2.0） | 添加 Apache-2.0 全文 |
| `THIRD_PARTY_NOTICES.txt` 列的是 OpenSSL/ngtcp2/libssh2 等原 Swift 仓库依赖，与当前纯 Rust 依赖不符；`ui/assets/ThirdPartyNotices.txt` 为重复文件 | 用 `cargo about generate` 生成真实声明并打入安装包；删除重复 |
| `ARCHITECTURE.md` 停留在 v0.5.0 / Flutter / 18 协议；"零信任 IPC"描述与实现不符 | 重写（见 §6 建议大纲），或移到 `docs/history/` |
| `Makefile` 仍含 `prepare-ui`/`flutter build`/`flutter test`（`make test` 必失败）；`prepare_flutter_desktop.py` 废弃；`.gitignore` Flutter 段 | 删除 Flutter 目标与脚本；`ui/assets` 迁到 `native-gui/assets` |
| `tests/unix_ipc_scm_rights_test.c`、`wire_protocols_v090_test.c` 未接入任何构建 | 接入 CI（`cc` crate 或 Makefile）或删除 |
| 三个独立 Cargo workspace，native-gui 重复编译 core | 根目录统一 workspace（见 §5.1） |
| 缺 `SECURITY.md`、`CHANGELOG.md`、`CONTRIBUTING.md` | 补齐；SECURITY.md 提供私密漏洞报告渠道 |

### 4.4 测试
- `controller.rs::verify_request`（Host/CSRF/Key）**零单测** → 补齐。
- 无 fuzz：`codec::parse_dns_response`、`geoip` mmdb、`sni_sniffer`、`packet`、`clash_yaml`、REALITY 握手解析、各协议帧解码器都适合 `cargo-fuzz`。
- 无 FFI panic/错误码测试。
- 依赖真实网络/外部夹具的测试未加 `#[ignore]`（`real_profiles_and_snell_e2e.rs`、`turn13_live_six_protocols.rs`、`lib.rs:4845` 读 `../../../tests/fixtures` 后 `unwrap`）→ 放入 `--features live-net` 或 `#[ignore]`，夹具缺失时 skip。
- 为每个 P0 修复补充回归测试（REALITY 无证书握手应失败、WG 伪造 counter 不污染窗口、订阅不能改写 controller 等）。

---

## 5. 架构优化建议

### 5.1 统一 Cargo Workspace

```toml
# /Cargo.toml（新增）
[workspace]
resolver = "2"
members = [
  "core/crates/*",
  "daemon/crates/*",
  "native-gui",
]

[workspace.package]
version = "0.10.0"
edition = "2021"
rust-version = "1.81"
license = "Apache-2.0"

[workspace.dependencies]
# 合并 core/daemon 现有 workspace.dependencies

[workspace.lints.rust]
unsafe_op_in_unsafe_fn = "deny"
[workspace.lints.clippy]
unwrap_used = "warn"      # 逐步收紧
expect_used = "warn"
```

收益：一份 `Cargo.lock`、一份 `target/`、依赖版本不再漂移、CI 缓存简化。

### 5.2 特权架构回归最小权限

```mermaid
flowchart LR
  GUI["Hajimi-Desktop (普通用户, 永不提权)"] -- "IPC: 已鉴权 + 参数白名单" --> SVC["hajimi-daemon (SYSTEM/root, 安装器注册)"]
  SVC -- "创建 TUN / 路由 / DNS" --> OS["操作系统"]
  SVC -- "SCM_RIGHTS fd / Wintun 会话句柄" --> GUI
  GUI -- "代理内核 in-process" --> NET["上游节点"]
```

- 守护进程只暴露**4 个**最小操作：`ActivateTun`、`DeactivateTun`、`Status`、`EmergencyRestore`；参数全部由服务端决定或白名单校验。
- 系统代理、自启动属于用户会话，由 GUI 直接设置。
- 客户端鉴权：Windows 签名者指纹 / macOS code requirement / Linux polkit。
- Windows 上 TUN 会话：守护进程创建 Wintun 适配器后，可通过 `DuplicateHandle` 将 ring 事件句柄传给 GUI，或由守护进程承载数据泵，GUI 通过共享内存交换（取舍见附录 B）。

### 5.3 大文件拆分

| 当前文件 | 目标模块 |
|---|---|
| `core-api/src/lib.rs`（5027 行） | `engine/{mod, lifecycle}.rs`、`log_hub.rs`、`relay.rs`、`routing_glue.rs`、`udp_nat.rs`、`rulesets_geoip.rs`、`profile_mgmt.rs`、`subscription.rs`、`tun_dns.rs`；e2e 测试移至 `tests/` |
| `protocol/src/connector.rs`（4291 行） | `connector/{mod, tls, vmess, shadowsocks, quic, hysteria, tuic, http_socks_out}.rs` |
| `protocol/src/snell.rs` | `snell/{kdf, obfs, v4, v6_profile, codec, udp, learn_cache}.rs` |
| `protocol/src/sudoku.rs` | `sudoku/{grid, table, http_mask, crypto, session, udp}.rs` |
| `protocol/src/qveil.rs` | `qveil/{handshake, quic_camo, frames, session, tcp_fallback, pool}.rs` |
| `protocol/src/udp_relay.rs` | `udp/{ss, trojan, quic_demux, hy1, hy2, tuic, tt, dns_util}.rs` |
| `native-gui/src/pages/proxies.rs`（3706 行） | `proxies/{node_list, node_form, group_form, share_import}.rs` + `tests/` |
| `native-gui/src/app.rs` | `app/{mod, jobs, persistence, shortcuts}.rs` |

### 5.4 抽取公共组件（消除重复）

| 组件 | 当前重复位置 |
|---|---|
| `common::tls::client_config(skip, alpn, pin)`（带缓存） | `carriers.rs`、`connector.rs` ×2 |
| `common::tls::read_record` | `qveil.rs:1054`、`reality_tls13.rs:796` |
| `common::frag::Reassembler` | Hy2 `udp_relay:1221`、TUIC `:1800`、QVeil `:2011` |
| `common::pool::SingleFlightPool<K, V>` | HY1/HY2/TUIC/TT/WG 连接池 |
| `common::dns::over_tcp()` + 统一长度上限 | `udp_relay.rs` ×2、`wireguard.rs` |
| `RuntimeEngine::apply_profile(parsed, ApplyOpts)` | `lib.rs:994-1049, 3612-3650, 3698-3733` |
| 热路径 `Vec::drain(..n).collect()`（81 处）→ `BytesMut::split_to` | snell/sudoku/connector 等 |

### 5.5 凭据卫生
- `OutboundNodeSpec` 等含密钥的结构体手写 `Debug` 并打码（`quic_mux.rs:57` 当前 `#[derive(Debug)]`）。
- 凭据字段统一 `Zeroizing<String>`；删除未使用的 `secrets.rs::EphemeralSecretBuffer` 或真正用起来。
- 日志 `klog!` 增加凭据脱敏过滤。

---

## 6. 文档重写建议

### README.md 修正点
- 补充"安全模型"一节：明确 GUI/守护进程边界、控制器仅回环、TLS 校验默认开启。
- 去除营销化描述中与实现不符的部分（如"零信任 IPC 鉴权"、遥测中的 PQC 会话计数）。
- 构建说明加入 `rust-toolchain.toml` 与统一 workspace 命令；加 MSRV 徽章。

### ARCHITECTURE.md 建议大纲
1. 总览（v0.10 / egui / 19 协议）与进程模型图
2. Crate 依赖关系图
3. 数据面：TUN → smoltcp → 路由 → 出站连接器
4. DNS：上游策略、Fake-IP 生命周期、严格加密模式
5. 控制面：REST 控制器、WebUI、FFI
6. 特权模型与威胁模型（STRIDE 表）
7. 配置格式与导入策略（订阅可覆盖/不可覆盖字段清单）
8. 构建、打包与发布流水线

---

## 7. 实施路线图

```mermaid
flowchart LR
  A["阶段 0 (立即, 1-2 天)<br/>止血"] --> B["阶段 1 (1-2 周)<br/>安全修复 v0.9.5"]
  B --> C["阶段 2 (2-4 周)<br/>工程化 v0.10.0"]
  C --> D["阶段 3 (持续)<br/>重构与性能"]
```

### 阶段 0：止血（立即）
- [ ] 轮换 fixtures 及 `proxies.rs:3653` 中所有真实服务器凭据，替换为假数据
- [ ] 修改 CI 触发条件，停止 push 覆盖 Release
- [ ] 暂停分发当前安装包 / 在 Release 页面标注安全公告

### 阶段 1：安全修复（v0.9.5）
- [ ] P0-1 守护进程鉴权重做（三端）+ 删除环境变量后门
- [ ] P0-2 IPC 参数白名单；移除 SetAutoStart/SetSystemProxy
- [ ] P0-3 停止 GUI 整体提权；DLL/守护进程仅从管理员目录加载并校验签名+哈希
- [ ] P0-4 订阅不可覆盖控制器/DNS；`/` 鉴权且仅回环；OsRng 密钥；修复 XSS
- [ ] P0-5 REALITY `cert_verified`；WG check→decrypt→commit；SSH pin/TOFU；入站认证
- [ ] D1/D2/D4 管道 ACL、IPC 超时、journal 目录 ACL
- [ ] C1 严格加密 DNS 默认开启；C3 mmdb 深度限制；C4 FFI catch_unwind
- [ ] 为以上每项补回归测试

### 阶段 2：工程化（v0.10.0）
- [ ] 统一 Cargo workspace + `rust-toolchain.toml` + `[workspace.lints]`
- [ ] CI：fmt / clippy / test / audit / deny / gitleaks；Actions 固定 SHA；最小权限
- [ ] 代码签名（Windows Authenticode、macOS Developer ID + notarize）与产物 attestation
- [ ] 清理 Flutter 残留；二选一安装器；版本号单一来源
- [ ] LICENSE、真实 THIRD_PARTY_NOTICES（cargo-about）、SECURITY.md、CHANGELOG.md
- [ ] 重写 ARCHITECTURE.md
- [ ] GUI：配置原子写 + 0600 权限、孤儿系统代理清理、UI 线程去阻塞

### 阶段 3：重构与性能（持续）
- [ ] 按 §5.3 拆分 8 个大文件；按 §5.4 抽取公共组件
- [ ] C2 TUN 缓冲按需分配；C13/C14 UDP NAT 重写；P8 QUIC single-flight；P10 Salamander 原地混淆；P11 cipher 缓存；C15 DoQ 连接复用
- [ ] YAML 解析器替换为 `serde_yaml`/`saphyr`
- [ ] cargo-fuzz 覆盖所有线级解析器，接入 CI 定期运行
- [ ] i18n、accesskit 无障碍支持
- [ ] 性能基准（criterion）：TUN 吞吐、每连接内存、UDP pps、DNS QPS，纳入 CI 回归

### 验收指标
| 指标 | 目标 |
|---|---|
| P0/P1 安全问题 | 100% 关闭并有回归测试 |
| 单文件最大行数 | ≤ 1500 行 |
| 非测试 `unwrap/expect` | 减少 50%，网络路径为 0 |
| CI 门禁 | fmt/clippy/test/audit/deny 全绿才可合并 |
| TUN 空闲每流内存 | ≤ 64 KiB（当前 1 MiB） |
| 发布产物 | 100% 签名 + SHA256SUMS 签名 |
| 文档与实现一致性 | ARCHITECTURE 中每项安全宣称均可在代码中定位 |

---

## 附录 A：做得好的地方（保持）

- 线级长度普遍有界：TLS 记录 16K+256、SSH 包 256K、WS 帧 16 MiB、DNS 4096、Hy2/QVeil 分片 64×128。
- 关键比较使用 `subtle::ct_eq`（REALITY HMAC、Finished、控制器密钥）；TLS 序号 `checked_add`。
- 临时私钥普遍 `zeroize`；`http_api_key` 使用 `Zeroizing` 且不序列化；Argon2 放在 `spawn_blocking`。
- `skip_cert_verify` 默认 false；订阅下载 32 MiB 上限、6 次跳转、默认拒绝明文 http、默认验证 TLS。
- DNS 压缩指针环检测（≤16 跳）；IPv6 扩展头链限深 8；SNI 嗅探全部带边界检查；YAML 解析限深 64。
- `go_rand` 仅用于 Sudoku 协议要求的确定性洗牌，密钥/nonce 均来自 CSPRNG。
- 守护进程 IPC 64 KiB 帧上限；全部使用 `Command::args`，无 `sh -c` / `cmd /c`。
- GUI 重绘分级节流（100 ms – 5 s）、日志唤醒节流、耗时任务基本已后台化；`sanitize_profile_stem` 防路径穿越。
- FFI 头文件与实现签名、48 字节遥测结构布局一致且有测试断言。

## 附录 B：Windows TUN 架构取舍

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. 守护进程承载 Wintun 数据泵，与 GUI 经共享内存/管道交换 IP 包 | GUI 完全不需要管理员；DLL 只在 Program Files 加载 | 多一次跨进程拷贝；实现量较大 |
| B. 守护进程承载**完整代理内核**（headless），GUI 仅作控制前端 | 最清晰的权限模型；与 mihomo/sing-box 服务模式一致；GUI 崩溃不断网 | 内核以 SYSTEM 运行，需更严格的输入校验 |
| C. 维持 GUI 提权（现状） | 实现最简单 | DLL 劫持、整个 GUI 以管理员运行、违背最小权限 |

**推荐方案 B**：`hajimi-core-api` 已有 `hajimi-core` 二进制与 REST 控制器，天然适合作为服务化内核；GUI 通过已鉴权的本地控制通道操作。
