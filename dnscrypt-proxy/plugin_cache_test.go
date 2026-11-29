package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func TestCacheOnlyReusesPlainAnswers(t *testing.T) {
	if err := initCachedResponses(64); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{cacheMinTTL: 60, cacheMaxTTL: 3600, cacheNegMinTTL: 60, cacheNegMaxTTL: 600}
	tests := []struct {
		name        string
		qName       string
		tweak       func(q *dns.Msg)
		servedStale bool
		wantHit     bool
	}{
		{"plain query", "plain.example.", func(*dns.Msg) {}, false, true},
		// The response comes back with CD=0 even when the query had CD=1, so the key must come from the query.
		{"CD=1 query", "cd.example.", func(q *dns.Msg) { q.CheckingDisabled = true }, false, false},
		{"NOTIFY", "notify.example.", func(q *dns.Msg) { q.Opcode = dns.OpcodeNotify }, false, false},
		{"stale answer", "stale.example.", func(*dns.Msg) {}, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := dns.NewMsg(tt.qName, dns.TypeA)
			tt.tweak(q)
			resp := EmptyResponseFromMessage(q)
			resp.Answer = []dns.RR{mustRR(tt.qName + " 300 IN A 192.0.2.1")}
			st := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
			st.questionMsg = q
			st.servedStale = tt.servedStale
			if err := (&PluginCacheResponse{}).Eval(&st, resp); err != nil {
				t.Fatal(err)
			}

			plain := dns.NewMsg(tt.qName, dns.TypeA)
			st = NewPluginsState(proxy, "udp", nil, "udp", time.Now())
			st.questionMsg = plain
			if err := (&PluginCache{}).Eval(&st, plain); err != nil {
				t.Fatal(err)
			}
			if st.cacheHit != tt.wantHit {
				t.Errorf("cache hit for a plain query = %v, want %v", st.cacheHit, tt.wantHit)
			}
		})
	}
}

// ECS adds EDNS0 to the query, which used to make a non-EDNS client look like it accepted large responses.
func TestECSKeepsNonEDNSPayloadSizeAt512(t *testing.T) {
	proxy := NewProxy()
	_, ipnet, _ := net.ParseCIDR("192.0.2.0/24")
	proxy.ednsClientSubnets = []*net.IPNet{ipnet}
	if err := proxy.InitPluginsGlobals(); err != nil {
		t.Fatal(err)
	}
	q := dns.NewMsg("example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	st := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
	if _, err := st.ApplyQueryPlugins(&proxy.pluginsGlobals, q.Data, nil); err != nil {
		t.Fatal(err)
	}
	if st.maxUnencryptedUDPSafePayloadSize != 512 {
		t.Errorf("maxUnencryptedUDPSafePayloadSize = %d, want 512", st.maxUnencryptedUDPSafePayloadSize)
	}
}

// BADVERS is 16, so the 4 rcode bits in the header are all zero and look like NOERROR.
func TestBADVERSResponseIsAnError(t *testing.T) {
	proxy := NewProxy()
	if err := proxy.InitPluginsGlobals(); err != nil {
		t.Fatal(err)
	}
	q := dns.NewMsg("example.com.", dns.TypeA)
	resp := EmptyResponseFromMessage(q)
	resp.UDPSize = 1232
	resp.Rcode = dns.RcodeBadVers
	if err := resp.Pack(); err != nil {
		t.Fatal(err)
	}
	st := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
	st.questionMsg = q
	if _, err := st.ApplyResponsePlugins(&proxy.pluginsGlobals, resp.Data); err != nil {
		t.Fatal(err)
	}
	if st.returnCode != PluginsReturnCodeResponseError {
		t.Errorf("returnCode = %v, want PluginsReturnCodeResponseError", st.returnCode)
	}
}

func TestValidateResponseForQueryRejectsOpcodeMismatch(t *testing.T) {
	q := dns.NewMsg("example.com.", dns.TypeA)
	r := EmptyResponseFromMessage(q)
	r.Opcode = dns.OpcodeNotify
	if err := validateResponseForQuery(q, r); err == nil {
		t.Fatal("a response with a different opcode was accepted")
	}
}

// Internal queries have no client address to log, but the name must still be blocked.
func TestBlockedNamesBlocksInternalQueries(t *testing.T) {
	nl, err := LoadNameList("test", "blocked.example\n", &map[string]WeeklyRanges{})
	if err != nil {
		t.Fatal(err)
	}
	bn := &BlockedNames{nameList: nl, logger: &bytes.Buffer{}, format: "tsv"}
	st := NewPluginsState(NewProxy(), "trampoline", nil, "udp", time.Now())
	if blocked, err := bn.check(&st, "blocked.example", nil); err != nil || !blocked {
		t.Fatalf("check() = (%v, %v), want (true, nil)", blocked, err)
	}
	if st.action != PluginsActionReject {
		t.Errorf("action = %v, want PluginsActionReject", st.action)
	}
}
