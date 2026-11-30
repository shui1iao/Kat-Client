# Kat Windows Client Core v0.8.33

Windows Client Core 独立发布版（`core_sequence 1796018000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.48，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **彻底修复大规则订阅切换与编辑超时卡死（`CORE_TIMEOUT`）**：
  - 将 `ownedRulePositions`、`captureSubscriptionLocal`、`manualRulesForEdit`、`manualSubscriptionRules`、`effectiveSubscription`、`findRuleBlock`、`recordSubscriptionEdits` 等全部 7 处 `O(N²)` 规则比对重构为严格 `O(N)` 规范 JSON 哈希索引 + `bytes.Equal` 快路径；
  - 将 `selectSubscription` 的解析、水合、diff 与文档构造全部移出全局锁 `h.mu`，仅在开头读取基准和末尾写回候选前微秒级加锁，彻底杜绝切换大订阅阻塞内核与状态查询；
  - 新增 10,000 条内联规则压测回归测试 `subscription_perf_test.go`（10,000 条规则切换实测 ~309 ms、编辑同步 ~329 ms）。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
