# Kat Windows Client Core v0.8.30

Windows Client Core 独立发布版（`core_sequence 1795988000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.45，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **修复切换订阅报 `invalid_kernel`**：切换或删除订阅时，自动修正悬空的 `routing.final` 与已卸载旧订阅的 DNS `detour` 引用，避免切订阅时被残余旧引用拦死；
- **完善安全中文错误透传与字段归类**：补齐规则数/规则集数/节点与策略组上限及空策略组的安全中文校验映射，并在订阅诊断 `section` 补齐 `routing` 与 `dns`。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
