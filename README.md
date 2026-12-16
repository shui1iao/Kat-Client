# Kat-Client

[![Release](https://img.shields.io/github/v/release/shui1iao/Kat-Client?style=flat-square&color=2563eb)](https://github.com/shui1iao/Kat-Client/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/shui1iao/Kat-Client/releases/latest)
[![Core](https://img.shields.io/badge/Core-Go%20System%20Stack-00ADD8?style=flat-square&logo=go&logoColor=white)](https://github.com/shui1iao/Kat-Server)
[![License](https://img.shields.io/badge/License-Source--Available-64748b?style=flat-square)](RIGHTS.md)

**Windows 原生桌面代理客户端**。WinUI 3 界面，内置自研纯 Go System Stack 内核，支持原生 TUN 透明代理、Smart 站点级智能优选、实时流量分析与 Clash YAML 订阅兼容。

[下载安装](#下载与安装) · [界面预览](#界面预览) · [核心特性](#核心特性) · [配套生态](#kat-生态组件) · [更新日志](RELEASE_NOTES.md)

> v0.3.0 开始使用 WinUI 3。下方为旧版界面参考。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-light.png" />
    <img alt="Kat-Client 概览界面" src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-light.png" width="100%" />
  </picture>
</p>

## 界面预览

以下为历史版本界面，代表迁移前的布局，非 WinUI 运行截图。

<table>
  <tr>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/policies-light.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/policies-light.png" alt="策略组与 Smart 智能优选" width="100%" /></a>
      <sub><b>策略组 · Smart 智能优选</b></sub>
    </td>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/nodes-dark.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/nodes-dark.png" alt="节点与订阅管理（深色模式）" width="100%" /></a>
      <sub><b>节点与订阅管理（深色模式）</b></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/connections-light.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/connections-light.png" alt="实时连接监控" width="100%" /></a>
      <sub><b>实时连接监控</b></sub>
    </td>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/rules-dark.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/rules-dark.png" alt="分流规则管理（深色模式）" width="100%" /></a>
      <sub><b>分流规则与外部资源（深色模式）</b></sub>
    </td>
  </tr>
</table>

<details>
<summary>查看浅色 / 深色双主题概览对比</summary>

<table>
  <tr>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-light.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-light.png" alt="浅色主题概览" width="100%" /></a>
      <sub><b>浅色主题</b></sub>
    </td>
    <td width="50%" align="center">
      <a href="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-dark.png"><img src="https://raw.githubusercontent.com/shui1iao/Kat-Client/c22b61dd3fd58c02bedd96aec800a13a678a799d/v0.2.40/overview-dark.png" alt="深色主题概览" width="100%" /></a>
      <sub><b>深色主题</b></sub>
    </td>
  </tr>
</table>

</details>

## 核心特性

- **极简原生桌面体验**：采用 WinUI 3 与 Win32，主界面不依赖 WebView2，原生深浅色主题切换、高分屏自绘托盘菜单、海量规则与并发连接全链路虚拟滚动。
- **自研纯 Go 高性能内核**：内置无 gVisor 依赖的纯 Go System Stack Windows Core，支持系统代理与原生 TUN（UDP 全锥形）模式。
- **Smart 站点级智能优选**：结合实时测速、历史稳定性与站点维度学习自动挑选低延迟最优节点，支持多策略组嵌套与手动锁定。
- **实时可视化监控**：内置 5 分钟 / 1 小时 / 12 小时双向实时速率柱图、24 小时代理/直连流量分布、Top 域名排行、按进程连接追踪与一键流媒体/AI 解锁检测。
- **订阅与分流管理**：支持 Clash YAML 订阅一键导入、定时刷新与本地可视化覆写；支持 `RULE-SET`、域名、IP/GeoIP、进程分流及实时规则判定测试。
- **安全可信的在线更新**：客户端与内核支持应用内分别检查与安装兼容更新，全程使用 Ed25519 离线数字签名校验。

## 支持协议

| 协议 | 说明 |
| --- | --- |
| **AnyTLS** | 支持 v1 / v2、TLS 会话复用、热备连接池与 UoT v2 |
| **Shadowsocks** | 支持 SS2022（SIP022）与 SS2017 AEAD 及原生 UDP |
| **Trojan** | 原版 TLS 1.2 / 1.3 密码认证与 UDP-over-TLS |
| **SOCKS5** | 支持标准 TCP CONNECT 与 UDP ASSOCIATE |

## 下载与安装

前往 [**Releases**](https://github.com/shui1iao/Kat-Client/releases/latest) 下载最新安装器：

| 文件 | 适用平台 | 说明 |
| --- | --- | --- |
| [**Kat-Setup-x64.exe**](https://github.com/shui1iao/Kat-Client/releases/latest/download/Kat-Setup-x64.exe) | Windows 10 / 11 (x64) | 完整安装器（内置最新 Windows Core 内核） |

- **在线升级**：已安装客户端的用户可直接在「设置 → 更新」中一键更新客户端或内核；也可直接运行新版安装器覆盖升级，原有配置与订阅会自动保留。
- **安装提示**：应用内更新使用 Ed25519 数字签名校验；安装器未购买商业 Windows Authenticode 证书，安装前请比对下载来源、版本和附件摘要。请以普通用户打开安装器，网络服务变更由系统单独请求授权。

## Kat 生态组件

| 项目 | 角色 | 仓库 |
| --- | --- | --- |
| **Kat-Client** | Windows 桌面客户端（含内置内核） | [shui1iao/Kat-Client](https://github.com/shui1iao/Kat-Client) |
| **Kat-Server** | Linux 服务端代理内核 & Windows 独立内核包 | [shui1iao/Kat-Server](https://github.com/shui1iao/Kat-Server) |
| **Kat-Manager** | Linux 服务端一键安装与管理脚本 | [shui1iao/Kat-Manager](https://github.com/shui1iao/Kat-Manager) |

## 构建、验证与许可

- 完整变更日志：[RELEASE_NOTES.md](RELEASE_NOTES.md)
- 复现构建说明：[BUILDING.md](BUILDING.md)
- 测试与审查证据：[VALIDATION.md](VALIDATION.md)
- 权利与许可说明：Kat 自研代码公开可见（source-available）并保留所有权利（非 MIT）；第三方组件保留各自原许可，详见 [RIGHTS.md](RIGHTS.md)。
