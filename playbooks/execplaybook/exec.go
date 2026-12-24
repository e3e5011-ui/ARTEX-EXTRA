package execplaybook

// 可执行剧本层(executable playbook layer)：在只读文档剧本(registry.json → skills/
// strix-playbooks/*.md，供 LLM 阅读)之外，再给同一套 vuln/recon 类别挂一张【可被代码
// 直接执行的有向无环图】。文档剧本回答"人/模型该怎么查"，可执行剧本回答"程序怎么查"，
// 两者按同一个 class 键对齐，互不覆盖：Load/PlaybookFor 的行为逐字未变。
//
// 为什么要它(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §1)：task 7 里
// 63.3M/72.07M token(88%) 烧在 worker 上，而 worker 的调用量被 traffic_search(47)、
// traffic_get(31)、node_detail(18)、list_assets(15) 这些纯检索/图读工具占住；
// "抓取审计 app.js/i18n.js/guard.js 梳理 API 端点"、".git/source map/.env/robots/CORS/
// HTTP 方法排查"、"CVE 匹配"这三类意图从头到尾都是确定性动作，交给代码跑是 0 token。
//
// 约定：每个步骤只做【只读探测】与【解析】，把结论以 Fact/Asset 的形式攒在 Result 里，
// 由调用方(agent.RuleWorker)直接写进图谱，绕过 LLM 的 record_fact/insert_assets 工具路径。

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed exec_registry.json
var embeddedExecRegistry []byte

// ExecStep 是 DAG 上的一个确定性动作。Action 必须是 Actions() 里登记过的名字；
// Needs 列出本步依赖的前序步骤名(用于拓扑排序与读取其输出)；With 是本步的参数，
// 值里可以写 {{param}} 占位符，渲染时用剧本参数替换。
type ExecStep struct {
	Name   string            `json:"name"`
	Action string            `json:"action"`
	Needs  []string          `json:"needs,omitempty"`
	With   map[string]string `json:"with,omitempty"`
	// Optional=true 的步骤失败只记一条 issue，不中断整张图(例如可选的 CVE 库查询)。
	Optional bool `json:"optional,omitempty"`
}

// ExecPlaybook 是一张具名、带参数的确定性步骤图。Class 与文档剧本共用同一套类别键，
// DocClass 非空时表示本剧本对应的文档剧本类别(便于升级到 AI 车道后给模型指路)。
type ExecPlaybook struct {
	Class    string     `json:"class"`
	Title    string     `json:"title"`
	Summary  string     `json:"summary"`
	DocClass string     `json:"doc_class,omitempty"`
	Params   []string   `json:"params,omitempty"`
	Steps    []ExecStep `json:"steps"`
}

type execDocument struct {
	FormatVersion int            `json:"format_version"`
	Note          string         `json:"note"`
	Playbooks     []ExecPlaybook `json:"playbooks"`
}

// ExecRegistry 是可执行剧本的只读查找表。
type ExecRegistry struct {
	note    string
	byClass map[string]*ExecPlaybook
	ordered []*ExecPlaybook
	issues  []string
}

// LoadExec 解析内嵌的 exec_registry.json。内嵌表损坏属于构建期缺陷，这里只记日志语义的
// issue 并返回空表，绝不 panic——与 Load 的宽容策略一致。
func LoadExec() *ExecRegistry {
	reg, err := ParseExec(embeddedExecRegistry)
	if err != nil {
		return &ExecRegistry{byClass: map[string]*ExecPlaybook{},
			issues: []string{"内嵌可执行剧本注册表损坏: " + err.Error()}}
	}
	return reg
}

// ParseExec 从原始 JSON 构建可执行剧本表，不碰文件系统(供测试与外部注册表使用)。
func ParseExec(data []byte) (*ExecRegistry, error) {
	var doc execDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("playbooks: 解析可执行剧本注册表失败: %w", err)
	}
	if doc.FormatVersion != 1 {
		return nil, fmt.Errorf("playbooks: unsupported exec format_version %d", doc.FormatVersion)
	}
	reg := &ExecRegistry{byClass: map[string]*ExecPlaybook{}, note: doc.Note}
	for i := range doc.Playbooks {
		pb := doc.Playbooks[i]
		key := normalize(pb.Class)
		if key == "" {
			reg.issues = append(reg.issues, "可执行剧本存在空类别，已跳过")
			continue
		}
		if _, dup := reg.byClass[key]; dup {
			reg.issues = append(reg.issues, fmt.Sprintf("可执行剧本类别 %q 重复", pb.Class))
			continue
		}
		if err := validateExec(&pb); err != nil {
			reg.issues = append(reg.issues, pb.Class+": "+err.Error())
			continue
		}
		copied := pb
		reg.byClass[key] = &copied
		reg.ordered = append(reg.ordered, &copied)
	}
	sort.Slice(reg.ordered, func(i, j int) bool { return reg.ordered[i].Class < reg.ordered[j].Class })
	return reg, nil
}

// validateExec 校验步骤名唯一、动作已登记、依赖存在且无环。未通过的剧本不进表。
func validateExec(pb *ExecPlaybook) error {
	if len(pb.Steps) == 0 {
		return fmt.Errorf("没有步骤")
	}
	seen := map[string]bool{}
	for _, st := range pb.Steps {
		if strings.TrimSpace(st.Name) == "" {
			return fmt.Errorf("存在未命名步骤")
		}
		if seen[st.Name] {
			return fmt.Errorf("步骤名 %q 重复", st.Name)
		}
		seen[st.Name] = true
		if _, ok := actions[st.Action]; !ok {
			return fmt.Errorf("步骤 %q 的动作 %q 未登记", st.Name, st.Action)
		}
	}
	for _, st := range pb.Steps {
		for _, need := range st.Needs {
			if !seen[need] {
				return fmt.Errorf("步骤 %q 依赖不存在的步骤 %q", st.Name, need)
			}
		}
	}
	if _, err := topoSort(pb.Steps); err != nil {
		return err
	}
	return nil
}

// ExecPlaybookFor 按类别或别名解析一张可执行剧本。未知类别返回 (zero,false)，不猜。
func (r *ExecRegistry) ExecPlaybookFor(class string) (ExecPlaybook, bool) {
	if r == nil {
		return ExecPlaybook{}, false
	}
	pb, ok := r.byClass[normalize(class)]
	if !ok {
		return ExecPlaybook{}, false
	}
	return *pb, true
}

// ExecClasses 返回全部可执行剧本(按类别排序)。
func (r *ExecRegistry) ExecClasses() []ExecPlaybook {
	if r == nil {
		return nil
	}
	out := make([]ExecPlaybook, 0, len(r.ordered))
	for _, pb := range r.ordered {
		out = append(out, *pb)
	}
	return out
}

// ExecIssues 返回加载时发现的问题(损坏条目已被跳过)。
func (r *ExecRegistry) ExecIssues() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.issues))
	copy(out, r.issues)
	return out
}

// normalize 与文档剧本注册表(playbooks.normalize)用同一套归一规则："Frontend Asset
// Audit"、"frontend-asset-audit"、"frontend_asset_audit" 解析到同一条目。两处各留一份
// 实现而不是互相 import，是为了让本包保持零内部依赖(agent 要 import 它，而 playbooks
// 的测试 import agent)。
func normalize(class string) string {
	s := strings.ToLower(strings.TrimSpace(class))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), "-")
	return s
}

// ---------- 执行环境 ----------

// HTTPResponse 是一次只读探测的结果。Body 已按 Env.MaxBody 截断。
type HTTPResponse struct {
	URL     string              `json:"url"`
	Method  string              `json:"method"`
	Status  int                 `json:"status"`
	Header  map[string][]string `json:"header,omitempty"`
	Body    string              `json:"body,omitempty"`
	Len     int                 `json:"len"`
	Elapsed time.Duration       `json:"-"`
	Err     string              `json:"error,omitempty"`
}

// HeaderValue 读一个响应头(大小写不敏感)，不存在返回空串。
func (r HTTPResponse) HeaderValue(name string) string {
	if r.Header == nil {
		return ""
	}
	if v, ok := r.Header[http.CanonicalHeaderKey(name)]; ok && len(v) > 0 {
		return v[0]
	}
	for k, v := range r.Header {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// Fetcher 是剧本唯一的网络出口。生产实现见 NewHTTPFetcher(走记录代理 + 平台 UA)；
// 测试传入内存实现即可在无网络、无数据库、无模型的前提下跑完整张图。
type Fetcher interface {
	Fetch(ctx context.Context, method, url string, headers map[string]string) HTTPResponse
}

// CVEHit 是一次指纹→漏洞库匹配的命中项。
type CVEHit struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score,omitempty"`
	HasPoC   bool    `json:"has_poc"`
	Query    string  `json:"query"`
}

// CVELookup 是漏洞库查询(vulndb 的只读子集)。nil 时 cve_lookup 步骤降级为"库不可用"。
type CVELookup interface {
	SearchFingerprint(ctx context.Context, query string) ([]CVEHit, error)
}

// Commander 是沙箱命令执行出口(internal/toolguard 的 runner 在宿主侧包一层即可)。
// 本补丁自带的三张剧本不依赖它——保留接口是为了后续作者能写需要外部工具的步骤。
type Commander interface {
	Run(ctx context.Context, command string) (stdout string, exitCode int, err error)
}

// TrafficRecorder 把剧本的探测记录进流量库(traffic/)，让确定性车道的请求和 worker 的
// curl 一样可回看。nil = 不记录(默认)。
type TrafficRecorder interface {
	RecordProbe(ctx context.Context, resp HTTPResponse)
}

// Env 是一次剧本执行的外部依赖集合。零值可用：没有 Fetcher 时，所有需要网络的步骤
// 都会记一条 issue 并跳过，整张图仍然正常收尾(不会因为缺依赖就报错)。
type Env struct {
	Fetch    Fetcher
	CVE      CVELookup
	Cmd      Commander
	Traffic  TrafficRecorder
	MaxFetch int // 单次执行允许的最大请求数(0 = 默认 48)
	MaxBody  int // 单个响应体保留字节数(0 = 默认 512KB)
	Logf     func(format string, args ...any)
}

func (e *Env) maxFetch() int {
	if e.MaxFetch > 0 {
		return e.MaxFetch
	}
	return 48
}

func (e *Env) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

// ---------- 执行结果 ----------

// Fact 是一条待写回探索图的事实(字段与 record_fact 的 payload 一一对应)。
type Fact struct {
	Summary    string  `json:"summary"`
	Detail     string  `json:"detail,omitempty"`
	Evidence   string  `json:"evidence,omitempty"`
	Confidence string  `json:"confidence,omitempty"` // observed | inferred
	AssetIDs   []int64 `json:"asset_ids,omitempty"`
}

// Asset 是一条待登记的资产(字段与 insert_assets 的元素一一对应，只保留确定性步骤
// 真正能产出的那几类：service / endpoint)。
type Asset struct {
	Type         string   `json:"type"`
	URL          string   `json:"url,omitempty"`
	Method       string   `json:"method,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	IP           string   `json:"ip,omitempty"`
	Port         int      `json:"port,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	StatusCode   *int     `json:"status_code,omitempty"`
	PageTitle    string   `json:"page_title,omitempty"`
}

// Signals 是升级判据(agent/escalation.go)读的那张表：剧本跑完后，哪些需要人/模型
// 判断的信号出现了。字段刻意扁平且全部可序列化，谓词表按字段名引用它们。
type Signals struct {
	UnknownBanner    bool     `json:"unknown_banner"`
	CVEWithPoC       bool     `json:"cve_with_poc"`
	AuthSurface      bool     `json:"auth_surface"`
	InjectableSink   bool     `json:"injectable_sink"`
	SecretsFound     int      `json:"secrets_found"`
	EndpointsFound   int      `json:"endpoints_found"`
	DisclosureHits   int      `json:"disclosure_hits"`
	ConflictingTools bool     `json:"conflicting_tools"`
	Confidence       float64  `json:"confidence"`
	Fingerprints     []string `json:"fingerprints,omitempty"`
	Notes            []string `json:"notes,omitempty"`

	// 车道 2 新增信号（auth-idor-probe / origin-ip-discovery）。全部默认零值，
	// 所以既有三张剧本的信号形状逐字不变；升级门按字段名(见 Map)读取它们。
	UnauthSensitive  bool `json:"unauth_sensitive"`   // 本应鉴权的敏感端点未授权即返回内容
	SharedSecret     bool `json:"shared_secret"`      // 静态共享密钥头(X-Admin-Secret 式)鉴权模式
	IDORCandidate    bool `json:"idor_candidate"`     // 顺序/可猜 ID 产出不同的 200，疑似越权读取
	RateLimitMissing bool `json:"rate_limit_missing"` // 重复调用同一敏感端点未见任何频率限制
	CloudflareFront  bool `json:"cloudflare_front"`   // 目标经 Cloudflare 前置(CF-Ray/Server=cloudflare)
	OriginExposed    bool `json:"origin_exposed"`     // 带 Host 头直连候选源站 IP 命中，CF/WAF 可绕过
}

// Map 把信号摊平成谓词表可以按名字取值的形式。
func (s Signals) Map() map[string]any {
	return map[string]any{
		"unknown_banner":     s.UnknownBanner,
		"cve_with_poc":       s.CVEWithPoC,
		"auth_surface":       s.AuthSurface,
		"injectable_sink":    s.InjectableSink,
		"secrets_found":      s.SecretsFound,
		"endpoints_found":    s.EndpointsFound,
		"disclosure_hits":    s.DisclosureHits,
		"conflicting_tools":  s.ConflictingTools,
		"confidence":         s.Confidence,
		"unauth_sensitive":   s.UnauthSensitive,
		"shared_secret":      s.SharedSecret,
		"idor_candidate":     s.IDORCandidate,
		"rate_limit_missing": s.RateLimitMissing,
		"cloudflare_front":   s.CloudflareFront,
		"origin_exposed":     s.OriginExposed,
	}
}

// StepOutcome 记录一个步骤跑了什么、产出多少，供审计与 UI 展示。
type StepOutcome struct {
	Name     string `json:"name"`
	Action   string `json:"action"`
	Requests int    `json:"requests"`
	Facts    int    `json:"facts"`
	Assets   int    `json:"assets"`
	Skipped  bool   `json:"skipped,omitempty"`
	Issue    string `json:"issue,omitempty"`
}

// Result 是一次剧本执行的全部产出。Facts/Assets 由调用方直接写进图谱。
type Result struct {
	Class    string        `json:"class"`
	Facts    []Fact        `json:"facts"`
	Assets   []Asset       `json:"assets"`
	Signals  Signals       `json:"signals"`
	Steps    []StepOutcome `json:"steps"`
	Requests int           `json:"requests"`
	Issues   []string      `json:"issues,omitempty"`
	// Exhausted=true 表示整张图跑完但什么都没探到(没有事实、没有资产)，
	// 调用方据此把意图标成 exhausted 而不是 done。
	Exhausted bool `json:"exhausted"`
}

// state 是执行期的可变状态，只在 Run 内部存在。
type state struct {
	params  map[string]string
	fetched map[string][]HTTPResponse // 步骤名 → 该步抓到的响应
	refs    map[string][]string       // 步骤名 → 该步解析出的 URL 列表
	tokens  map[string][]string       // 步骤名 → 该步解析出的指纹/标记
	res     *Result
	budget  int
}

func (s *state) spend() bool {
	if s.budget <= 0 {
		return false
	}
	s.budget--
	return true
}

// ActionFunc 是一个确定性动作的实现。
type ActionFunc func(ctx context.Context, env *Env, st *state, step ExecStep) error

var actions = map[string]ActionFunc{
	"http_fetch":   actionHTTPFetch,
	"extract_refs": actionExtractRefs,
	"fetch_refs":   actionFetchRefs,
	"scan_js":      actionScanJS,
	"probe_paths":  actionProbePaths,
	"http_methods": actionHTTPMethods,
	"header_audit": actionHeaderAudit,
	"fingerprint":  actionFingerprint,
	"cve_lookup":   actionCVELookup,
	"run_command":  actionRunCommand,
	"summarize":    actionSummarize,
	// 车道 2（auth-idor-probe / origin-ip-discovery）新增的确定性动作。
	"auth_probe":       actionAuthProbe,
	"idor_probe":       actionIDORProbe,
	"rate_limit_probe": actionRateLimitProbe,
	"detect_fronting":  actionDetectFronting,
	"origin_probe":     actionOriginProbe,
}

// Actions 返回已登记的动作名(排序)，供文档与测试核对。
func Actions() []string {
	out := make([]string, 0, len(actions))
	for name := range actions {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Run 按拓扑序执行一张剧本图。params 至少要给剧本声明的全部 Params；缺参数直接报错，
// 因为一张缺 base_url 的 recon 图跑出来的"什么都没发现"是假阴性，比报错更危险。
func (pb ExecPlaybook) Run(ctx context.Context, env *Env, params map[string]string) (*Result, error) {
	if env == nil {
		env = &Env{}
	}
	for _, need := range pb.Params {
		if strings.TrimSpace(params[need]) == "" {
			return nil, fmt.Errorf("剧本 %s 缺少必需参数 %q", pb.Class, need)
		}
	}
	order, err := topoSort(pb.Steps)
	if err != nil {
		return nil, fmt.Errorf("剧本 %s: %w", pb.Class, err)
	}
	st := &state{
		params:  params,
		fetched: map[string][]HTTPResponse{},
		refs:    map[string][]string{},
		tokens:  map[string][]string{},
		res:     &Result{Class: pb.Class, Signals: Signals{Confidence: 0.5}},
		budget:  env.maxFetch(),
	}
	for _, step := range order {
		if err := ctx.Err(); err != nil {
			st.res.Issues = append(st.res.Issues, "执行被取消: "+err.Error())
			break
		}
		before := *st.res
		run := actions[step.Action]
		outcome := StepOutcome{Name: step.Name, Action: step.Action}
		if run == nil { // validateExec 已挡住，这里是防御性分支
			outcome.Skipped, outcome.Issue = true, "动作未登记"
			st.res.Steps = append(st.res.Steps, outcome)
			continue
		}
		stepErr := run(ctx, env, st, step)
		outcome.Facts = len(st.res.Facts) - len(before.Facts)
		outcome.Assets = len(st.res.Assets) - len(before.Assets)
		outcome.Requests = st.res.Requests - before.Requests
		if stepErr != nil {
			outcome.Issue = stepErr.Error()
			st.res.Issues = append(st.res.Issues, step.Name+": "+stepErr.Error())
			st.res.Steps = append(st.res.Steps, outcome)
			if !step.Optional {
				env.logf("[execplaybook] %s 步骤 %s 失败: %v", pb.Class, step.Name, stepErr)
				break
			}
			continue
		}
		st.res.Steps = append(st.res.Steps, outcome)
	}
	st.res.Exhausted = len(st.res.Facts) == 0 && len(st.res.Assets) == 0
	return st.res, nil
}

// topoSort 对步骤做 Kahn 拓扑排序，顺带检出环。同层步骤保持注册表里的声明顺序，
// 所以同一张图在任何机器上的执行顺序完全一致(确定性是本车道的全部意义)。
func topoSort(steps []ExecStep) ([]ExecStep, error) {
	indeg := map[string]int{}
	byName := map[string]ExecStep{}
	children := map[string][]string{}
	for _, st := range steps {
		byName[st.Name] = st
		if _, ok := indeg[st.Name]; !ok {
			indeg[st.Name] = 0
		}
		for _, need := range st.Needs {
			indeg[st.Name]++
			children[need] = append(children[need], st.Name)
		}
	}
	var ready []string
	for _, st := range steps { // 按声明顺序入队，保证稳定
		if indeg[st.Name] == 0 {
			ready = append(ready, st.Name)
		}
	}
	out := make([]ExecStep, 0, len(steps))
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		out = append(out, byName[name])
		for _, child := range children[name] {
			indeg[child]--
			if indeg[child] == 0 {
				ready = append(ready, child)
			}
		}
	}
	if len(out) != len(steps) {
		return nil, fmt.Errorf("步骤依赖存在环")
	}
	return out, nil
}

// render 把 {{param}} 占位符替换成剧本参数。未知占位符原样保留，便于一眼看出写错。
func (s *state) render(in string) string {
	if !strings.Contains(in, "{{") {
		return in
	}
	out := in
	for k, v := range s.params {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

func (s *state) with(step ExecStep, key, def string) string {
	v := strings.TrimSpace(s.render(step.With[key]))
	if v == "" {
		return def
	}
	return v
}

func (s *state) withInt(step ExecStep, key string, def int) int {
	v := strings.TrimSpace(step.With[key])
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// inputs 汇总本步依赖的前序步骤抓到的响应。
func (s *state) inputs(step ExecStep) []HTTPResponse {
	var out []HTTPResponse
	for _, need := range step.Needs {
		out = append(out, s.fetched[need]...)
	}
	return out
}

// fetch 发一次只读请求并计入预算；预算耗尽时返回 ok=false，让步骤优雅收尾。
func (s *state) fetch(ctx context.Context, env *Env, step ExecStep, method, url string, headers map[string]string) (HTTPResponse, bool) {
	if env.Fetch == nil {
		return HTTPResponse{}, false
	}
	if !s.spend() {
		s.res.Issues = append(s.res.Issues, step.Name+": 达到单次执行的请求上限，后续探测已跳过")
		return HTTPResponse{}, false
	}
	resp := env.Fetch.Fetch(ctx, method, url, headers)
	resp.URL, resp.Method = url, method
	if env.MaxBody > 0 && len(resp.Body) > env.MaxBody {
		resp.Body = resp.Body[:env.MaxBody]
	}
	resp.Len = len(resp.Body)
	s.res.Requests++
	s.fetched[step.Name] = append(s.fetched[step.Name], resp)
	if env.Traffic != nil {
		env.Traffic.RecordProbe(ctx, resp)
	}
	return resp, true
}

func (s *state) addFact(f Fact) {
	if strings.TrimSpace(f.Summary) == "" {
		return
	}
	if f.Confidence == "" {
		f.Confidence = "observed"
	}
	s.res.Facts = append(s.res.Facts, f)
}

func (s *state) addAsset(a Asset) {
	if a.Type == "" {
		return
	}
	for _, have := range s.res.Assets {
		if have.Type == a.Type && have.URL == a.URL && have.Method == a.Method {
			return // 幂等：同一 URL/方法只登记一次
		}
	}
	s.res.Assets = append(s.res.Assets, a)
}

func (s *state) note(text string) {
	s.res.Signals.Notes = append(s.res.Signals.Notes, text)
}
