---
name: c2
description: 实验室 listener、agent 元数据注册和任务队列；能力默认可用，仅有 plumbing，没有命令执行后端。
---

# C2 listener / agent plumbing（实验室模式）

本入口只有注册、HTTP 监听、任务描述队列和长度/SHA-256 回执。它不是完整 C2
服务器，不生成 payload、implant、stager、shellcode，不执行命令，不提供 shell、
持久化、免杀、加密信道、域名前置、多租户或专用 UI。

C2 工具默认装配给有任务上下文的 worker，不要求操作员策略或逐次人工批准。操作员
策略存在时，`targets`、回调地址、端口和过期时间仍作为范围约束。未配置回调地址
和端口时使用 loopback 与系统临时端口，监听后返回实际端口。

| 工具 | 输入与行为 |
|---|---|
| `c2_agent_register` | `target`；创建六字段元数据记录并打开 HTTP listener |
| `c2_agent_list` | `target`；只列本任务、本 worker intent、本目标的注册记录 |
| `c2_task_enqueue` | `target`、`agent_id`、`description`；正文最多 4096 字节 |
| `c2_task_list` | `target`、`agent_id`；只列任务 ID、状态、长度、SHA-256、时间 |
| `c2_task_result` | `target`、`agent_id`、`task_id`；读取结果摘要，不返回原文 |

监听器与 callbacks 共用 lease 表、锁及 TCP 端口占用，跨任务排重。每任务最多 64
个端口预留，每个 listener 最多 8 个连接，读写截止 2 秒，整个请求最多 24 KiB，
body 最多 16 KiB。只接受与注册目标完全相同的来源 IP，不信任
`X-Forwarded-For`。

注册返回随机 agent ID 和 `/c2/<id>` 路径。beacon、取任务和结果回传只是实验室
协议接线；没有自注册端点。队列只在内存中，取走后清除，不跨重启恢复。

目标、公开地址和 bind 地址必须使用字面 IP。loopback、RFC1918/ULA、link-local
单播和全球单播可用；未指定、组播、保留地址、云元数据、ARTEX 管理端口以及全局/
任务黑名单仍拒绝。

EVIDENCE_GAP：无真实 agent、真实信道、TLS/密码学认证、NAT、容器端口发布或完整
服务集成验证。来源 IP 与随机 ID 不能证明远端程序身份；不能据此宣称安全公网通道
或执行成功。队列不跨重启，取走后不会自动重投。
