# 反自适应防御三件 — 2026-12-21

对照 @Ryusoohow 的 7 层防御段子,补上我们表里标红的三个真空缺。都落成脚本库内置 + 一个
skill;JA3 的 Go 侧改动给设计(需加依赖,本机编不了,不塞假实现)。

## 1. 自适应防御检测 → 退场（已建）
- 脚本 `defense_adaptivity_watch.py`(scriptlib 内置):喂最近尝试的 JSONL,打分识别
  金丝雀触发 / 刚能用的编码被封(实时调优) / 脏数据卡解析 / 整段 IP 封 / 418 常驻 agent 回复,
  返回 STOP / SLOW / CONTINUE 和动作建议。纯 stdlib,无网络。已测:上面段子那套 → score 22 → STOP。
- skill `anti-adaptive-defense`:怎么读信号、何时退场(STOP 就记 fact+报 finding+交回操作员,
  别再换一个编码/代理/payload——自适应防御把你每次新尝试都当训练数据)。
- **为什么不是拦截规则**:ARTEX 拦截引擎只 match tool_input(见 intercept/intercept.go
  ruleMatches,只有 tool_name/tool_input 两个 target),自适应信号在 tool_output(响应里),
  引擎匹配不到,所以由 agent 跑 watch 脚本自判,挂在现有 FAILLOOP/ANTIPOLL 循环守卫上。
  今天并的 v4 ArtexPot 规则仍在 input 侧把你挡在碰金丝雀之前。

## 2. 签名请求重放时间窗（已建）
- 脚本 `replay_timing_probe.py`:重放抓到的签名请求前,先识别 nonce/timestamp/signature/ttl
  参数,再以可测延迟重发同一请求比对接受情况,量出"500ms 重放窗"。窗口紧 + 服务端验签 =
  重放死路,转去理解签名怎么生成。只发你抓到的那条请求,标注仅授权目标。

## 3. JA3/TLS 指纹（脚本自检已建；Go 归一化是设计）
- 脚本 `tls_ja3_self.py`:问公共指纹回显(tls.peet.ws)我们出口呈现的 JA3/JA4/HTTP2 指纹,
  并判是否和声称的浏览器 UA 一致(OpenSSL ClientHello 短、无 GREASE,WAF 一眼识破伪造 UA)。
  不一致 → 建议目标向流量走真 Chromium(sandbox playwright)而不是伪 UA 的裸 HTTP。
- **Go 侧(待你拍板,需加依赖)**:现在 `internal/httpidentity` 只归一化 UA,TLS 指纹没动。
  要让目标向 HTTP 客户端的 JA3 真的像浏览器,得把 target-facing 的 `http.Transport` 换成
  uTLS(`refraction-networking/utls`)的 `UTLSConn`,按 `HelloChrome_Auto` 之类的 ClientHello
  指纹拨号,和 UA 池对应的浏览器对齐。这会引入一个新依赖、改 webfetch/customtool-http 的拨号层,
  我本机没 Go 工具链编不了,所以没写进去——要做我给补丁,你本地编。
  **硬件指纹伪造(显卡渲染哈希/机器码)不做**,段子里也证明伪造必被交叉核验打回,立场一致。

## 清单
- 新内置脚本:`tls_ja3_self` · `replay_timing_probe` · `defense_adaptivity_watch`(scriptlib 共 17)
- 新 skill:`skills/anti-adaptive-defense/`
- Go lint 放行表加 `tls.peet.ws`
- 全 py_compile 过、lint 净;watch 脚本逻辑已用样例跑通。无 Go 编译(无工具链)。
