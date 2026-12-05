# 哈基米 (Hajimi) Desktop v0.9.4 — 纯 Rust 19 协议跨平台桌面代理客户端

基于 [yz9999/hajimi](https://github.com/yz9999/hajimi) 与后量子抗封锁协议 [yz9999/QVeil](https://github.com/yz9999/QVeil) 深度打磨的 **100% 纯 Rust 三端原生桌面客户端**（零外部 `sing-box` / `mihomo` / `xray` 进程依赖、零 Electron/WebView 套壳），严格对齐各协议官方开源仓库字节规范，并融合 2026 前沿抗 DPI 网络层与 Liquid-Glass 流体玻璃交互设计。

## v0.9.4 核心升级亮点

1. **上游官方开源仓库 1:1 报文规范对齐**
   - **Hysteria 2 (`apernet/hysteria`)**：对齐 8 字节 `[uint32 SessionID][uint16 PacketID][uint8 FragID][uint8 FragCnt]` UDP 帧头与分片重组、HTTP/3 `/auth` `:status = 233` (`HyOK`) 校验、`Hysteria-Padding` 随机填充，以及 **Gecko** QUIC Long-Header 分片混淆 + `Salamander` BLAKE2b 双层混淆。
   - **AnyTLS v2 (`anytls/anytls-go`)**：完整支持服务端动态 `cmdUpdatePaddingScheme (6)` 解析与热缓存、首包 TLS-in-TLS 双包切分、`cmdSYNACK (7)` 远端拨号错误透传，以及 `sing-box` `sp.v2.udp-over-tcp.arpa:0` **UoT v2** (`0x00/0x01/0x02` ATYP)。
   - **TrustTunnel v1.0 (`TrustTunnel/TrustTunnel`)**：对齐 Chrome `131072` HTTP/2 初始流窗口、必填 `user-agent` 握手头、`407` 鉴权拦截与原生 `CONNECT _udp2` 多路复用双向 UDP 隧道（兼容 RFC 9298 MASQUE）。
   - **XTLS REALITY + XHTTP (`XTLS/Xray-core`)**：打通 `REALITY + XHTTP` 与 `REALITY + WebSocket` 组合链路，支持 HTTP/2 `XMUX` 多路复用流、`Referer: https://...?x_padding=XXX...` 随机长度填充、HTTP/1.1 Keep-Alive 复用与 `Transfer-Encoding: chunked` 解码，以及 `X25519MLKEM768` (`0x11EC`) 后量子受阻自动平滑回退。
   - **mKCP 有界通道与零句柄泄漏**：采用 `mpsc::channel(256)` 背压控制与 `watch` 关闭信号联动回收后台 UDP 协程。
2. **前沿网络科技赋能**
   - **Google BBR QUIC 拥塞控制**（`quinn::congestion::BbrConfig` + `4 MiB` 数据报缓冲）
   - **抗侧信道双峰包长整形引擎**（`TrafficMorphMode`: `Off` / `Balanced` 握手重分帧 / `Stealth` 全周期隐匿，无需服务端配合即可打散 TLS/AEAD 包长指纹）
   - **Zero-RTT TLS `ClientHello` SNI 与 HTTP `Host` 无损嗅探 + 0.5-RTT 首包合并**（消除直连 IP 请求的阻塞式 DNS 反查）
   - **抖动感知混合 UCB1 + 指数退避熔断隔离 + 实时网络质量指数 (`NQI 0..100`)**
3. **Liquid-Glass 2026 桌面 UI 与 `:6171` Web 控制台**
   - **4 倍细分 Catmull-Rom 三次样条双流向波形图** + 鼠标悬停十字准星历史任意秒吞吐回溯浮窗
   - **270° 径向 NQI 网络质量与 `±ms` EWMA 抖动仪表盘** + 4 格信号强度条 + 4 模式智能节点排序 + 右键快捷菜单
   - **`⌘K` 全局指令流**、`⌘R` 并发测速、`⌘1..⌘9` 极速视图跳转、53 款高阶主题 + L1/L2/L3 三套导航骨架

## 三端一键编译出成品

### 方式一：GitHub Actions 云端三端全自动打包（推荐）
将代码推送至 GitHub 仓库（或打 `v0.9.4` Tag / 手动点击 `Run workflow`），`.github/workflows/build-desktop-matrix.yml` 将并行产出并自动发布至 GitHub Releases：
- **Windows x64**：`Hajimi-Desktop-v0.9.4-Windows-x64-Standalone.exe`（内嵌守护进程与 WHQL 签名 `wintun.dll` 单文件版）、`Portable.zip` 与 `Setup.exe` 安装包
- **macOS Universal (`arm64 + x86_64`)**：`Hajimi-Desktop-v0.9.4-macOS-Universal.dmg`（Apple Silicon 与 Intel 双架构通用镜像）
- **Linux x64**：`hajimi-desktop_0.9.4_amd64.deb` 与 `Hajimi-Desktop-v0.9.4-Linux-x64-Portable.tar.gz`

### 方式二：本机一键构建脚本
```bash
# macOS (自动生成 Universal .dmg) / Linux (自动生成 .deb + Portable .tar.gz)
chmod +x scripts/build-all-platforms.sh
./scripts/build-all-platforms.sh

# Windows PowerShell (自动生成内嵌 Wintun 单文件 .exe + Portable .zip + NSIS Setup.exe)
pwsh -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1
```
