package main

import (
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	netproxy "golang.org/x/net/proxy"
)

func TestParseAltSvcH3Port(t *testing.T) {
	tests := []struct {
		name       string
		headers    []string
		originPort uint16
		wantPort   uint16
		wantH3     bool
		wantClr    bool
	}{
		{"h2 only does not enable h3", []string{`h2=":443"; ma=2592000`}, 443, 0, false, false},
		{"h3-29 only does not enable h3", []string{`h3-29=":443"; ma=2592000`}, 443, 0, false, false},
		{"comma separated h3 after h3-29", []string{`h3-29=":443"; ma=2592000, h3=":443"; ma=2592000`}, 443, 443, true, false},
		{"comma separated h3 first", []string{`h3=":8443", h2=":443"; ma=60`}, 8443, 8443, true, false},
		{"non-origin port skipped for later origin match", []string{`h3=":8443"; ma=60, h3=":443"; ma=60`}, 443, 443, true, false},
		{"origin match before non-origin h3 port", []string{`h3=":443"; ma=60, h3=":8443"; ma=60`}, 443, 443, true, false},
		{"only non-origin port returns port 0 with advertisesH3", []string{`h3=":8443"; ma=60`}, 443, 0, true, false},
		{"clear directive", []string{`clear`}, 443, 0, false, true},
		{"other host rejected", []string{`h3="other.example:443"; ma=60`}, 443, 0, false, false},
		{"port zero rejected", []string{`h3=":0"; ma=60`}, 443, 0, false, false},
		{"unclosed quote rejected", []string{`h3=":443`}, 443, 0, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, h3, clr := parseAltSvcH3Port(tt.headers, tt.originPort)
			if port != tt.wantPort || h3 != tt.wantH3 || clr != tt.wantClr {
				t.Errorf("parseAltSvcH3Port(%q, %d) = (%d, %v, %v), want (%d, %v, %v)",
					tt.headers, tt.originPort, port, h3, clr, tt.wantPort, tt.wantH3, tt.wantClr)
			}
		})
	}
}

// Otherwise QUIC would bypass the proxy.
func TestHTTP3DisabledWithProxy(t *testing.T) {
	proxyURL, _ := url.Parse("http://127.0.0.1:8080")
	var direct netproxy.Dialer = netproxy.Direct
	for name, configure := range map[string]func(*XTransport){
		"http_proxy": func(xt *XTransport) { xt.httpProxyFunction = http.ProxyURL(proxyURL) },
		"proxy":      func(xt *XTransport) { xt.proxyDialer = &direct },
	} {
		xt := NewXTransport()
		xt.http3 = true
		configure(xt)
		xt.rebuildTransport()
		if xt.h3Transport != nil {
			t.Errorf("HTTP/3 is still enabled with %s set", name)
		}
	}
}

// The 15 minute grace TTL for stale addresses used to be raised to the 4 hour minimum.
func TestSaveCachedIPsKeepsGivenTTL(t *testing.T) {
	xt := NewXTransport()
	before := time.Now()
	xt.saveCachedIPs("stale.example", []net.IP{net.ParseIP("192.0.2.1")}, ExpiredCachedIPGraceTTL)
	xt.cachedIPs.RLock()
	item := xt.cachedIPs.cache["stale.example"]
	xt.cachedIPs.RUnlock()
	if item == nil || item.expiration == nil {
		t.Fatal("the addresses were not cached with an expiration")
	}
	if ttl := item.expiration.Sub(before); ttl < ExpiredCachedIPGraceTTL || ttl > ExpiredCachedIPGraceTTL+time.Minute {
		t.Errorf("cached for %v, want %v", ttl, ExpiredCachedIPGraceTTL)
	}
}

// Run with -race: resolvers get promoted while other goroutines read the list.
func TestPromoteResolverConcurrently(t *testing.T) {
	xt := NewXTransport()
	xt.bootstrapResolvers = []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				_ = xt.getBootstrapResolvers()
				xt.promoteResolver(&xt.bootstrapResolvers, "192.0.2.2:53")
				xt.promoteResolver(&xt.bootstrapResolvers, "192.0.2.3:53")
			}
		})
	}
	wg.Wait()
}
