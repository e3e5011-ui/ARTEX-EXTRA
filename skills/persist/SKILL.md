---
name: persist
description: 任务级持久化登记与清除队列；能力默认可用，但当前没有已接线的平台执行器。
---

# 持久化登记（实验室模式）

持久化工具默认装配给有任务上下文的 worker，不要求操作员策略或逐次人工批准。
任务必须处于可运行状态；操作员策略存在时，`targets`、`persist_commands`、过期
时间和命令格式仍作为范围约束。

| 入口 | 登记类型 kind | 对应机制 |
|---|---|---|
| `persist_scheduled` | schtasks / cron / systemd_timer | Windows 计划任务 / Linux cron / systemd timer |
| `persist_service` | sc_service / systemd_service | Windows sc.exe create / Linux systemd service |
| `persist_runkey` | registry_run / startup_directory | Windows Run 键 / 启动目录 |
| `persist_list` | — | 列出本任务、本 worker/intent 的登记和清除状态 |
| `persist_remove` | — | 按 entry_id 清除本任务、本 worker/intent 的登记 |

每条登记包含目标字面 IP、类型、名称、触发器和过期时间。操作员配置
`persist_commands[target]` 时，可提交匹配的命令或摘要；未配置时接受工具输入的
直接 `command`。命令仍经过格式检查，不扩展为其他持久化方法。

创建工具先在进程内账本登记，再调用执行器。当前服务器 `PersistApply=nil`，真实
创建会返回 EVIDENCE_GAP；单元测试只注入内存 mock。未在真实目标创建计划任务、
服务、注册表项或启动目录项。

`persist_list` 返回 entry_id、目标、类型、触发器、名称、过期时间和状态；命令只
返回长度和 SHA-256。清除必须由后端确认后才删除登记。任务终止、过期、服务关闭
或创建失败会进入清除队列并记录 `activity(kind=postex, action=cleanup_queued)`。

目标必须是字面 IP。loopback、RFC1918/ULA、link-local 单播和全球单播可用；未指定、
组播、保留地址、云元数据、ARTEX 管理端口以及全局/任务黑名单仍拒绝。

EVIDENCE_GAP：登记表和清除队列只在进程内，不跨崩溃或重启恢复；没有真实平台
执行器、真实目标、完整 PostgreSQL 服务集成或终态任务独立清除通道。当前不能宣称
已在目标上创建或清除持久化项。
