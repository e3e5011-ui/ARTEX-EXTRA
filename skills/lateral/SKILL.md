---
name: lateral
description: 任务级横向入口与范围说明；能力默认可用，ligolo/Impacket 真实适配器尚未接线。
---

# 横向移动（实验室模式）

只在任务 scope 允许的实验室目标内使用。postex 横向能力默认可用，不要求操作员
策略或逐次人工批准；任务必须处于可运行状态。操作员策略存在时，`targets`、
`lateral_commands`、`pivot_agents`、端口和过期时间仍作为范围约束。

| 工具 | 当前行为 |
|---|---|
| `pivot_open` | 为一个字面 IP 目标建立受限 SOCKS5 CONNECT 前端；未配置端口时使用临时端口。真实 ligolo 适配器缺失时返回 EVIDENCE_GAP。 |
| `pivot_list` / `pivot_close` | 只列出或关闭同任务、同 worker/intent 的会话。 |
| `proxychains_config` | 固定写入本任务目录的 `proxychains-<pivot_id>.conf`，0600、独占创建；关闭 pivot 时删除。 |
| `lateral_smb_exec` | 只接受 `psexec.py` / `wmiexec.py`；生产 Impacket 沙箱适配器未接线，真实执行返回 EVIDENCE_GAP。 |
| `lateral_winrm_exec` | HTTP 5985 `/wsman` Basic SOAP 客户端；只有 mock 协议验证。 |

操作员配置 `lateral_commands[target]` 时，命令必须匹配；未配置时接受工具输入的
精确命令并执行格式检查。操作员配置 `pivot_agents[target]` 时，agent ID 必须匹配；
未配置时接受工具输入的 agent ID。

Pivot 不创建宿主 TUN/路由，不支持 DNS、UDP 或 BIND。目标必须是字面 IP。loopback、
RFC1918/ULA、link-local 单播和全球单播可用；未指定、组播、保留地址、云元数据
`169.254.169.254`、ARTEX 管理端口以及全局/任务黑名单仍拒绝。

WinRM 凭据只从 `ARTEX_WINRM_USERNAME` / `ARTEX_WINRM_PASSWORD` 读取。该客户端
只有 HTTP Basic，不含 NTLM、TLS 或消息加密。任务停止、过期或服务关闭时资源会被
回收，失败不会自动重试远程命令。

`activity(kind=postex)` 记录 opened/executed/closed/denied；命令、agent/回调输入
与配置内容只记长度和 SHA-256。

EVIDENCE_GAP：无真实 ligolo agent/proxy、无真实 SMB/WinRM 目标或测试账户；本机
未安装 Impacket，`ARTEX_INSTALL_IMPACKET=false`；无完整 PostgreSQL 服务到横向
适配器的端到端验证。不要用 Bash、交互 shell 或全局 proxychains 配置替代尚未接线
的适配器。
