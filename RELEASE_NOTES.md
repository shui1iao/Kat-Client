# Kat-Client v0.2.52 (Windows Core v0.8.34)

独立固定侧边栏与设置页「内存占用」显示刷新节奏为约 2 秒的正式发布版（client sequence `1796059000`，继续内置现行 Windows Core v0.8.34 `core_sequence 1796038000`；配套 Linux Server v0.8.4 与 Kat-Manager v0.1.4）。

## 主要更新
- **修复「内存占用」数字在测速、启动或频繁操作时一秒跳动多次的问题**：
  - 将 `runtime.memory_bytes` 的界面展示刷新与高频状态轮询解耦，统一独立维持在约 **2 秒** 一次的稳定节奏（含 200ms 轮询抖动容差，常态 2 秒轮询不跳拍、测速与并发刷新不闪跳）；
  - 保留内核停止/不可达立刻清空、首次启动/重启（PID 变更）立刻显示新值以及系统时钟回拨自愈；
  - 节点测速进度、延迟结果、内核运行状态与系统代理/TUN 状态仍保持原有的即时刷新频率，不受影响。

## 升级与兼容性
- 本次未变更 Windows Core（保持 `v0.8.34`）、Linux Server（保持 `v0.8.4`）与 Kat-Manager（保持 `v0.1.4`）。
- 本发布使用 Ed25519 密钥（`key_id 0afa646ee76f17d8`）完成 schema 1 + schema 2 离线包签与在线更新清单签名，不含 Authenticode 代码签名。
