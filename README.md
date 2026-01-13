# CartoReQursor

## 简介

CartoReQursor 是一个实验性的递归解析器原型，实现了 RFC 9539（Unilateral Opportunistic Deployment of Encrypted Recursive-to-Authoritative DNS）中递归解析器在“递归到权威”路径上的 Opportunistic DoQ（DNS-over-QUIC）探测与回退策略。它不是权威服务器，也不是转发器。

该实现支持：
- 纯 UDP Do53 监听客户端查询
- 迭代递归解析（root -> TLD -> authoritative）
- 基于权威服务器 IP 的 DoQ 状态管理与探测
- DoQ 优先、Do53 回退的机会式策略

## 主要特性

- DoQ 客户端：ALPN=doq，UDP/853，禁用 SNI，证书不校验
- 按“权威 IP”建立状态机（非 NS 名称或 zone）
- 状态包含：会话状态、握手时间、成功/失败/超时、最后响应、队列
- Do53 与 DoQ 并行探测，避免“失败即关闭”
- 支持 DoQ 流并行（每个查询一个 QUIC stream）
- 基础持久化：记录 DoQ 失败/成功状态，用于 damping 与 persistence

## 目录结构

- cmd/resolver/main.go
  - 启动 UDP 解析器，监听客户端请求
  - 输出统计与日志

- pkg/recursive/engine.go
  - 解析引擎，发送 Do53/DoQ 请求
  - 统计、探测调度、fallback 处理

- pkg/recursive/iterative.go
  - 迭代解析流程
  - root hints + delegation 追踪

- pkg/state/state.go
  - RFC9539 状态机与表
  - DoQ 状态、队列、计时器

- pkg/state/persist.go
  - 失败/成功状态持久化

- pkg/transport/do53.go
  - UDP/53 查询

- pkg/transport/doq.go
  - QUIC/853 查询
  - SNI=空、证书跳过、ALPN=doq

- pkg/util/log.go
  - 日志输出

## 编译与运行

### 本地运行

在项目根目录：

```
go run .\cmd\resolver\
```

默认监听地址：

- 127.0.0.1:5300

### 测试

```
go test ./...
```

## 使用方式

示例：

```
dig @127.0.0.1 -p 5300 one.one A
```

解析器将进行：
- Do53 查询（必要时）
- DoQ 握手与探测（机会式）
- 如 DoQ 成功，则后续查询优先使用 DoQ

## RFC 9539 行为实现说明

### 状态索引
- 所有加密状态都按“权威 IP”索引，不按 NS 名或 zone。

### Do53 与 DoQ 的组合策略
- 若已有 DoQ 会话或最近成功，则不发送 Do53
- 否则发送 Do53，并发起 DoQ 探测
- DoQ 失败时不会导致查询失败，只回退 Do53

### 关键计时器（默认值）
- persistence = 3 天
- damping = 1 天
- timeout = 4 秒

### TLS/SNI 策略
- TLS ServerName 为空（不发送 SNI）
- InsecureSkipVerify=true（不校验证书）

### 失败与回退
- DoQ handshake 失败 -> 记录 fail -> 回退 Do53
- 会话中断 -> 清除 session -> 回退 Do53
- 只要 Do53 仍可用，永不“fail closed”

## 当前限制（原型特性）

- 未实现 DoT
- 未实现 EDNS0 caching/完整缓存
- DoQ 仅维护 1 条连接（每权威 IP）
- 仅支持 A/AAAA 迭代查询
- 持久化数据只存状态，不存 ticket

## 日志说明

常见日志示例：

- `DoQ handshake start -> <ip>:853`
- `DoQ handshake fail ...`
- `transport decision ip=... doq=... do53=... status=...`

你可以从日志判断：
- 是否处于 damping
- 是否已经有 DoQ 成功记录
- 是否在 DoQ 连接握手阶段

## 常见问题

### 为什么 DoQ 一直不触发？
如果某 IP 之前握手失败，damping 会阻止短时间内重复握手。这是 RFC 9539 规定行为。

### 为什么 DoQ 握手成功但无后续查询？
当前原型不会强制只用 DoQ；若 Do53 已成功返回，DoQ 查询可能被标记为已处理。

### state.json 是什么？
持久化的 DoQ 成功/失败状态，用于恢复 damping/persistence。删除它会清空状态。

## 许可与用途

本项目为实验性原型，用于研究 RFC9539 递归解析器行为。请勿直接用于生产环境。


## ??????

?????????

- Client UDP Listener?cmd/resolver?
  - ????????Do53/UDP?
  - ????????

- Recursive Engine?pkg/recursive?
  - ???????root -> TLD -> authoritative?
  - ? IP ??????
  - ?? Do53 / DoQ ?????

- Transport Layer?pkg/transport?
  - Do53?UDP/53 ????
  - DoQ?QUIC/853 ?????ALPN=doq?? SNI?

- State Manager?pkg/state?
  - RFC9539 ???
  - persistence / damping / timeout ???
  - DoQ/Do53 outstanding ??

- Persistence?pkg/state/persist.go?
  - ?? DoQ ??/?????? damp/persist

????????

```
Client UDP Query
    -> Recursive Engine
        -> State Decision (per authoritative IP)
            -> DoQ (QUIC/853)  [opportunistic]
            -> Do53 (UDP/53)   [fallback/parallel]
        <- Response (first valid wins)
    <- Client UDP Response
```

