package httpidentity

// Target-facing TLS fingerprint normalization.
//
// Problem: ARTEX normalizes the HTTP User-Agent (useragent.go) but the TLS
// ClientHello was still Go's crypto/tls default. A forged browser UA over a Go
// (BoringSSL-unlike) handshake is a WAF tell: the JA3/JA4 fingerprint does not
// match the browser the UA claims, so anti-bot layers flag the request instantly.
//
// Fix: dial target-facing HTTPS with uTLS using a ClientHello that matches the UA
// family (Chrome/Firefox/Safari/Edge), so the JA3 lines up with the UA.
//
// Scope of this v1 (documented, honest):
//   - Applies on DIRECT connections and SOCKS proxies (anything that reaches the
//     target through Transport.DialTLSContext). It does NOT apply through an HTTP
//     CONNECT proxy, where Go performs its own TLS after CONNECT and never calls
//     DialTLSContext. For JA3 normalization behind a proxy, use a SOCKS5 proxy
//     from the pool, or route through the real Chromium (playwright) path.
//   - ALPN is pinned to http/1.1. The preset ClientHellos advertise h2, but Go's
//     net/http.Transport speaks HTTP/1.1 over a conn returned by DialTLSContext;
//     advertising h2 and then speaking 1.1 breaks servers that pick h2. Pinning
//     http/1.1 keeps the cipher/curve/extension ordering (the bulk of the JA3)
//     browser-like, at the cost of the ALPN entry. A future iteration can wire
//     x/net/http2 over the uTLS conn to restore h2.
//
// Gated by ARTEX_HTTP_UTLS (off unless set to a non-empty, non-"0" value), so the
// default behavior is unchanged until an operator opts in.

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// UTLSEnabled reports whether target-facing uTLS fingerprinting is turned on.
func UTLSEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_HTTP_UTLS"))
	return v != "" && v != "0"
}

// helloIDForUA picks a uTLS ClientHello preset matching the browser the UA claims,
// so the JA3 fingerprint is consistent with the advertised User-Agent.
func helloIDForUA(ua string) utls.ClientHelloID {
	switch {
	case strings.Contains(ua, "Firefox"):
		return utls.HelloFirefox_Auto
	case strings.Contains(ua, "Edg"):
		return utls.HelloChrome_Auto // Edge is Chromium; Chrome hello matches
	case strings.Contains(ua, "Chrome"):
		return utls.HelloChrome_Auto
	case strings.Contains(ua, "Safari"):
		return utls.HelloSafari_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// ApplyUTLS installs a uTLS DialTLSContext on tr, keyed to the given UA, honoring
// the transport's existing TLS config (RootCAs / InsecureSkipVerify / ServerName).
// It is a no-op when uTLS is disabled, when a tr is nil, or when an HTTP proxy is
// configured (CONNECT proxies bypass DialTLSContext — see the scope note above).
// Pass the same UA that Apply() set on the request so UA and JA3 agree.
func ApplyUTLS(tr *http.Transport, ua string) {
	if tr == nil || !UTLSEnabled() || tr.Proxy != nil {
		return
	}
	helloID := helloIDForUA(ua)
	base := tr.TLSClientConfig
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	tr.ForceAttemptHTTP2 = false
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg := &utls.Config{ServerName: host}
		if base != nil {
			cfg.InsecureSkipVerify = base.InsecureSkipVerify
			cfg.RootCAs = base.RootCAs
			if base.ServerName != "" {
				cfg.ServerName = base.ServerName
			}
			cfg.MinVersion = base.MinVersion
		}
		// Build the preset spec, then pin ALPN to http/1.1 (see scope note), so the
		// JA3 ordering stays browser-like but net/http can speak HTTP/1.1 over it.
		spec, err := utls.UTLSIdToSpec(helloID)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = []string{"http/1.1"}
			}
		}
		uconn := utls.UClient(raw, cfg, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			_ = raw.Close()
			return nil, err
		}
		if err := uconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return uconn, nil
	}
}
