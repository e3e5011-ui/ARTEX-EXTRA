---
name: ad-recon
description: AD 依赖与状态说明；当前没有可用 AD runtime，服务器明确返回 EVIDENCE_GAP。
---

# AD 侦察入口（未接线）

当前只提供可选 Impacket 安装声明和入口清单。服务器对 `ad_recon=true` 明确返回
EVIDENCE_GAP，没有接线任何 AD 执行工具。不可通过 Bash、交互 shell 或自定义工具
替代未接线的 AD runtime。

| 入口名 | 当前状态 |
|---|---|
| GetNPUsers.py | 待接线：授权实验室 AS-REP 查询原语 |
| GetUserSPNs.py | 待接线：授权实验室 SPN 查询原语 |
| secretsdump.py | 未开放 |
| psexec.py | 未开放 |
| wmiexec.py | 未开放 |

`Dockerfile.sandbox` 的 `ARTEX_INSTALL_IMPACKET=false` 默认关闭。仅显式构建参数
为 true 时安装固定版本 `impacket==0.12.0`；当前未构建该镜像、未安装依赖、未接触
任何域控。

EVIDENCE_GAP：无已验证的沙箱镜像、实验室域控、测试账号和 AD 响应样本。安装声明
不代表可用能力；后续实现仍需任务 scope、出站策略、审计和授权实验室端到端验证。
