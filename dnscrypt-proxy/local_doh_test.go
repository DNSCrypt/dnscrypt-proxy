package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestLocalDoHStatusCodes(t *testing.T) {
	proxy := NewProxy()
	proxy.localDoHPath = "/dns-query"
	proxy.xTransport = NewXTransport()
	if err := proxy.InitPluginsGlobals(); err != nil {
		t.Fatal(err)
	}
	h := localDoHHandler{proxy: proxy}

	// Pad a query to exactly the largest size we accept.
	maxQuery := dns.NewMsg("max-get.example.", dns.TypeA)
	maxQuery.UDPSize = uint16(MaxDNSPacketSize)
	padding := &dns.PADDING{}
	maxQuery.Pseudo = append(maxQuery.Pseudo, padding)
	if err := maxQuery.Pack(); err != nil {
		t.Fatal(err)
	}
	padding.Padding = strings.Repeat("58", MaxDNSPacketSize-len(maxQuery.Data))
	if err := maxQuery.Pack(); err != nil {
		t.Fatal(err)
	}
	if len(maxQuery.Data) != MaxDNSPacketSize {
		t.Fatalf("padded query is %d bytes, want %d", len(maxQuery.Data), MaxDNSPacketSize)
	}

	get := func(encoded string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+encoded, nil)
		req.Header.Set("Accept", "application/dns-message")
		return req
	}
	oversizedPost := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(make([]byte, MaxDNSPacketSize+1)))
	oversizedPost.Header.Set("Content-Type", "application/dns-message")

	tests := []struct {
		name       string
		maxClients uint32
		req        *http.Request
		want       int
	}{
		{"too many clients", 0, get(""), http.StatusServiceUnavailable},
		{"invalid base64", 10, get(strings.Repeat("!", 24)), http.StatusBadRequest},
		{"oversized POST body", 10, oversizedPost, http.StatusRequestEntityTooLarge},
		// The largest query must get past the size check. There are no servers to answer it, hence the 500.
		{"largest GET query", 10, get(base64.RawURLEncoding.EncodeToString(maxQuery.Data)), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		proxy.maxClients = tt.maxClients
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, tt.req)
		if rec.Code != tt.want {
			t.Errorf("%s: status = %d, want %d (body %q)", tt.name, rec.Code, tt.want, rec.Body.String())
		}
	}
}

func TestCaptivePortalMapRejectsWildcardNames(t *testing.T) {
	proxy := &Proxy{captivePortalMapFile: writeTestFile(t, "captive-portals.txt", "*.apple.com 192.0.2.1\n")}
	if _, err := loadCaptivePortalMap(proxy); err == nil {
		t.Fatal("a wildcard name was accepted in the captive portal map")
	}
}

func TestNetProbeLoadsCaptivePortalMapWithoutTimeout(t *testing.T) {
	proxy := &Proxy{captivePortalMapFile: writeTestFile(t, "captive-portals.txt", "captive.apple.com 192.0.2.1\n")}
	if err := NetProbe(proxy, "9.9.9.9:53", 0); err != nil {
		t.Fatal(err)
	}
	if proxy.captivePortalMap == nil || len(*proxy.captivePortalMap) != 1 {
		t.Fatal("the captive portal map wasn't loaded with netprobe_timeout = 0")
	}
}
