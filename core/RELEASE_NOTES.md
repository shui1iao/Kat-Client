# Kat Windows Client Core v0.8.28

Windows Client Core 独立发布版（`core_sequence 1795968000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.43，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **原始订阅文件留存与只读读取 (`subscription.read`)**：导入或更新订阅成功时，将原始订阅文本原封不动存入该订阅的不可变目录（`source.raw`，带 SHA-256 校验，不膨胀主配置，随版本清理自动回收），供客户端订阅页直接只读查看；旧版本导入尚未留存原文的订阅自动回退返回已保存快照 YAML。
- **修复订阅切换启用 `apply_failed` 根因与错误吞咽**：
  - 全局模式下切换或删除订阅时自动修正已失效的 `client.global_group`，避免直接校验失败；
  - `subscription.select` 校验失败时直接透传真实错误码、字段和中文提示，`subscription.status` 新增 `invalid_document` / `invalid_kernel` / `document_too_large` 与 `global_group` 细分诊断，不再一律糊成 `apply_failed`；
  - 导入未激活订阅时同步对其规则集、GeoIP 与 ASN 资源做完整校验；
  - `subscription.select` 支持 `edit_only` 离线保存订阅名称、链接、更新间隔与下载方式，无需强制联网更新。
- **非激活订阅快照外置瘦身 (`snapshot.json`)**：未启用的订阅将其完整快照外置存入独立不可变目录，主配置文件仅留轻量元信息与计数，切换启用或更新时透明加载，避免多订阅膨胀撞上 1 MiB 文档上限。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
