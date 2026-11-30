# Kat Windows Client Core v0.8.34

Windows Client Core 独立发布版（`core_sequence 1796038000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.50，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **订阅与外部规则集瞬态网关故障自动重试**：
  - 在 `subscription_fetch.go` 的 `fetchFull` 下载层对上游临时 `HTTP 502 / 503 / 504`（如 GitHub CDN / Varnish `retry-after: 0` 瞬态 503）执行最多 2 次短间隔自动重试（350 ms / 900 ms，严格遵循上下文取消，4xx 错误不重试），并补充单元测试 `TestFetchFullRetriesTransient503AndNot404`。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
