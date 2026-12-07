# Kat Windows Client Core v0.8.35

Windows Client Core 独立发布版（`core_sequence 1796108000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.57，Linux Server 保持最新 v0.8.4）。

## 主要更新
- 新增只读 IPC 接口 `resources.read`（`{"kind":"rule_set","name":...}`）：返回规则集加载时保留的不可变快照（格式、类型、总条数、条目、更新时间），不触发下载、不重新读取磁盘；单次最多 2 万条或 4 MiB，超出时 `truncated: true` 并给出完整总数；二进制 mrs/srs 规则集只返回条数。
- 快照与实际用于匹配的索引来自同一份源：从缓存恢复时核对完整 SHA-256，摘要缺失或不符即重新解析。
- 内核未运行、规则集不存在、尚未加载成功分别返回 `core_not_running`、`unsupported`、`resource_read_failed`。
- 路由与规则匹配逻辑未变。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
