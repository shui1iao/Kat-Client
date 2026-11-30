# Kat Windows Client Core v0.8.31

Windows Client Core 独立发布版（`core_sequence 1795998000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.46，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **全局共享路由数据库（`databases/`）**：
  - 将 GeoIP 国家数据库（`country.mmdb`）和 ASN 数据库（`asn.mmdb`）从单个订阅私有目录拆出，统一存放在工作目录 `databases/` 下供所有订阅共用；
  - 卸载、切换或删除订阅不再删除共享数据库，彻底修复多订阅切换时触发「使用国家 GeoIP 规则前请先配置 GeoIP 数据库」的问题；
  - 切换旧版订阅时自动将既有订阅目录中的数据库迁入全局共享目录并绑定，原有订阅无需重拉即可正常启用；
  - `resources.list` 与 `resources.refresh` 支持全局展示与独立下载/更新共享 GeoIP/ASN 数据库（内核运行或停止均可更新）。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
