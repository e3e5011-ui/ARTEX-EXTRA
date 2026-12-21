---
name: strix-playbooks
description: Strix Web 漏洞检查剧本库：按已确认的漏洞类别（rce/ssti/ssrf/xxe/sqli/xss/idor/jwt/file-inclusion-upload/business-logic）取用检查方法与证据要求。只写检查方法，不含 payload、不提供 exploit 代码、不接自动执行。
---

# Strix 剧本库

按已确认的 Web 漏洞类别，读取本目录下对应的剧本文件取用检查方法与证据要求：

| 类别 | 文件 |
|---|---|
| rce | `rce.md` |
| ssti | `ssti.md` |
| ssrf | `ssrf.md` |
| xxe | `xxe.md` |
| sqli | `sqli.md` |
| xss | `xss.md` |
| idor | `idor.md` |
| jwt | `jwt.md` |
| file-inclusion-upload | `file-inclusion-upload.md` |
| business-logic | `business-logic.md` |

剧本只写检查方法与证据要求，不含 payload、不提供 exploit 代码、不接自动执行。目录说明见 `README.md`。
