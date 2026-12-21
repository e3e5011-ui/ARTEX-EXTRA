# 内置工具 + 脚本库层 — 2026-12-21

## A. 哈希三件（已建，可验证）

1. **hash_lookup 本地查询库**
   - 生成脚本 `arsenal/hashkit/wordlist_to_hashdb.py`：wordlist → SQLite
     `lookups(algo,hash BLOB,plain) WITHOUT ROWID`，原始摘要字节做主键（比 hex 省一半），
     `INSERT OR IGNORE` 去重。支持 md5/ntlm/sha1；NTLM=MD4(utf-16le)，内置纯 Python MD4
     兜底（新 OpenSSL 的 hashlib 已无 md4）。rockyou×3 算法约几百 MB，比彩虹表小两个量级，
     查询是一次索引 seek。
   - 工具 `arsenal/custom-tools/hash_lookup.json`（script/deferred，绑 worker/pentest/
     mainagent/auto/retester 五核心）：传 hash/hashes（hex），algo 默认 auto（32 hex 先试
     md5 再 ntlm，40 hex sha1），接受 `user:hash`、`LM:NT` 形式；只读打开 DB
     （`$ARTEX_HASHDB`，默认 `/opt/hashdb/hashes.sqlite`）。命中输出 `CRACKED [algo] h = plain`，
     并提示登记进复用链。
   - **已测**：生成 15 行库，md5/ntlm/sha1 三算法 round-trip 命中；`P@ssw0rd` NTLM=
     e19ccf75ee54e06b06a5907af13cef42 正确；4/5 命中、miss 与 `DOMAIN\user:hash` 前缀解析正常。

2. **hashcat + john 进沙箱镜像**
   - `Dockerfile.sandbox` apt 行加 `hashcat john`。配合 `skills/hash-cracking/SKILL.md` 的
     预算纪律：异步 + `--runtime` 上限；快哈希（NTLM -m1000 / MD5 -m0 / SHA1 -m100）rockyou+规则
     分钟级；慢哈希（bcrypt/sha512crypt/Kerberos）只跑小词表。大库 `/opt/hashdb` 只读挂载，
     不烧进镜像。

3. **破解结果进凭据复用链**
   - `skills/hash-cracking/SKILL.md` 第 5 步：每个破出的口令 `record_fact` +
     写入现有 `db.CredentialAccount{Username,Password,Endpoint,Protocol}`（凭据分析管线已有
     的结构，见 `db/credentials.go`），后续喷洒/横向自动消费；并记录口令模式供规则破解与
     喷别的号。单点破解不写库=白破。

落地：
```
go build ./... && docker build -f Dockerfile.sandbox -t ruoji6/artex-sandbox:latest .
python3 arsenal/hashkit/wordlist_to_hashdb.py rockyou.txt -o /opt/hashdb/hashes.sqlite
python3 arsenal/import_arsenal.py   # 导入 hash_lookup 等工具
```

## B. 真缺口：可复用脚本库层（设计，待你拍板再建）

你说得对，三层各差一口气：
- **skill** = 散文 playbook：教怎么做，代码现写。
- **custom tool** = 平台 API 工具：定义好的能力，不是“打这个靶的脚本”。
- **worker 沙箱脚本** = 随 intent 工作区沉底：不索引、不可检索、跨任务不复用。

于是目录枚举 / JS 端点提取 / 注入探针被每个 worker 重写一遍，烧 token 还重复踩坑。

**提议补第四层：script library（打靶脚本的可检索复用库）**，落在 DB 而非工作区：

1. **存储**：新表 `script_library(id, name, lang, tags[], purpose, code, sha256,
   origin_task, uses, last_used, created_by_agent)`。沙箱脚本成功产出结果时，worker 可
   `save_script`（去重按 sha256）。与 `skill_usage` 同风格：无外键、跨任务存活。
2. **检索**：`find_script(query|tags)` 工具 + 可选向量检索（复用你已有的 coldgraph/
   嵌入设施），按 purpose/tags 召回；返回代码 + 用法，worker 直接 `run` 而不是重写。
3. **信任边界**（关键）：库里的脚本是 **agent 自产**，复用前仍过沙箱 + 现有拦截规则
   （含今天并入的 v4 反第三方代码/反蜜罐）。不自动执行历史脚本、不跨 engagement 泄漏
   目标专属常量（URL/凭据参数化成入参）。
4. **沉淀而非散落**：和 skill 互补——skill 讲方法论，script library 存“上次真能跑的那段代码”。
   目录枚举/JS 端点提取/注入探针这类高频脚本，第一次写完即入库，后续召回复用。

这层要动 Go（表 + 两个 host 工具 + worker 存取钩子 + 可选嵌入召回），比哈希三件大。
要我按上面的 schema 直接建第一版（存储 + find/save 工具 + 去重，先不接嵌入），还是你先定
存储位置和信任策略？
