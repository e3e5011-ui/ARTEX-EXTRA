package execplaybook

// 生产用 Fetcher：确定性车道的唯一网络出口。它刻意复用 worker 那条出口通道的约定——
// 走记录代理(MITM)、信任其 CA、带平台统一 UA(internal/httpidentity)，所以剧本的探测
// 和 worker 的 curl 一样可被流量库留痕、一样不会用一个"裸 Go UA"暴露自己。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
)

// FetcherOptions 配置生产 Fetcher。ProxyURL 为空则直连；CACertPath 非空时把该 CA
// 并入信任根(经 MITM 重签的 HTTPS 能正常校验通过，而不是关掉校验)。
type FetcherOptions struct {
	ProxyURL   string
	CACertPath string
	Timeout    time.Duration
	MaxBody    int64
}

type httpFetcher struct {
	client  *http.Client
	maxBody int64
}

// NewHTTPFetcher 按 opts 组装一个只读探测用的 HTTP 客户端。证书读取失败不致命：
// 退回系统信任根，并由调用方从响应里的 Err 看到校验失败，而不是静默放行。
func NewHTTPFetcher(opts FetcherOptions) Fetcher {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	maxBody := opts.MaxBody
	if maxBody <= 0 {
		maxBody = 512 * 1024
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if opts.ProxyURL != "" {
		if u, err := url.Parse(opts.ProxyURL); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	if opts.CACertPath != "" {
		if pem, err := os.ReadFile(opts.CACertPath); err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig.RootCAs = pool
			}
		}
	}
	return &httpFetcher{
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			// 确定性车道要看见重定向本身(301 到首页 = 没命中)，所以不自动跟随。
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		maxBody: maxBody,
	}
}

func (f *httpFetcher) Fetch(ctx context.Context, method, target string, headers map[string]string) HTTPResponse {
	out := HTTPResponse{URL: target, Method: method}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	httpidentity.Apply(req)
	for k, v := range headers {
		// net/http 忽略 Header 里的 Host，必须写 req.Host 才真正改虚拟主机——
		// origin-ip-discovery 带原始 Host 头直连候选源站 IP 正依赖这一点。
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := f.client.Do(req)
	out.Elapsed = time.Since(start)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBody))
	if err != nil {
		out.Err = err.Error()
	}
	out.Status = resp.StatusCode
	out.Header = map[string][]string(resp.Header)
	out.Body = string(body)
	out.Len = len(body)
	return out
}
