<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN信任索引器

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-trust-indexer`是OpenAgenet（OAN）链上公告的Rust只读索引服务。它同步区块链治理和凭证吊销事件，形成基础设施授权状态投影，并为根节点、注册节点、发现节点和第三方VC颁发节点提供稳定的HTTP查询接口。

索引器不持有治理私钥，也不提交链上交易。运行时信任判断需要将索引器投影与根节点颁发的授权VC及当前VP核验结果结合使用。

该服务避免每个运行时消费者都嵌入Sui客户端、重放治理历史、理解合约升级并维护独立事件游标。它把链特有事件转换为稳定的按主体查询HTTP投影，同时保留来源序列、交易、摘要、时间、新鲜度和事件缺口信息，供调用方独立复核。

根节点在颁发和判断基础设施权限时使用这些投影；注册节点和发现节点据此解释当前及历史授权；身份运行时在VP核验时可把治理投影与VC状态结合；运维工具则用于对比链上状态与网络实际配置。

信任索引器既可服务官方网络，也可由第三方运营自己的治理读取面。运行索引器不会获得治理权或节点授权，它只提供一套可验证的只读模型，并向调用方显式呈现模型是否新鲜、完整。

## 当前能力

- Sui事件查询、分页游标和断点续传；
- 用于历史核验和恢复审计的Checkpoint扫描；
- 注册、发现和第三方VC颁发节点的当前与历史授权投影；
- 凭证吊销事件和颁发方单调序列投影；
- 同时识别原始及升级后的Sui包事件；
- 健康、新鲜度、事件缺口和同步状态诊断；
- 类型化配置、离线检查和脱敏查看。

系统实现两种互补同步模式。事件查询模式是常规低时延链路，持久化分页事件游标；Checkpoint审计模式通过Sui gRPC扫描获接受的事件发布包，用于历史重建、缺口排查和升级验证。两条链路写入同一确定性投影和原始事件证据库。

授权投影支持针对单一精确主体的当前和历史时点查询。调用方可以判断某个注册节点、发现节点或VC颁发节点在凭证颁发时是否处于治理有效状态，以及当前是否仍然有效，无需从一页无关全局事件中推测主体历史。

凭证吊销投影记录颁发方、凭证标识摘要、颁发方单调序列、交易和事件位置，用于回答吊销检查。索引器不成为凭证存储库，完整VC仍由对应注册节点或VC颁发节点提供。

健康和状态接口公开同步模式、游标、最后同步时间、最新治理序列、接受的包集合、摘要缺口和Checkpoint落后量。运行时消费者可以在证据过旧或不完整时明确拒绝，而不是把任意HTTP响应当作当前信任事实。

## 快速开始

```powershell
cargo run -- --config local-indexer.toml init-config
cargo run -- --config local-indexer.toml sync-once
cargo run -- --config local-indexer.toml serve
```

Sui可升级包的事件类型仍引用最初定义事件的包。升级后应正确设置`chain.event_type_package_id`和`chain.emitting_package_ids`，以同时支持常规事件查询和Checkpoint审计。

## HTTP接口

- `/health`、`/v1/summary`和`/v1/status`；
- 初始化、主体、注册节点、发现节点和VC颁发节点查询；
- `/governance-active`当前治理状态；
- `/governance-at`指定时间点的历史状态；
- `/v1/events`和`/v1/raw-events`；
- `/v1/revocations/check`凭证吊销检查；
- `/v1/revocations/events`吊销事件列表；
- `/v1/admin/sync-once`单次同步。

主体类型代码为：`1`注册节点、`2`发现节点、`3`第三方VC颁发节点。

## 配置检查

```powershell
oan-trust-indexer --config configs/mainnet.example.toml check-config
oan-trust-indexer --config configs/mainnet.example.toml print-effective-config
```

标量环境变量使用`OAN_INDEXER__...`前缀。有效配置输出会隐藏端点、令牌等敏感值。

## 构建与测试

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

合约一致性测试需要兄弟仓`oan-bulletin-contracts`。

## 许可证

本治理与信任基础设施仓采用`Apache-2.0`许可证。OpenAgenet品牌及官方身份相关权利另行保留。
