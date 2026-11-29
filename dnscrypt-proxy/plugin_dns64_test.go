package main

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func TestDNS64RejectsInvalidPrefixes(t *testing.T) {
	for _, prefix := range []string{"192.0.2.0/24", "64:ff9b::/65", "64:ff9b::/128"} {
		proxy := &Proxy{listenAddresses: []string{"127.0.0.1:53"}, dns64Prefixes: []string{prefix}}
		if err := (&PluginDNS64{}).Init(proxy); err == nil {
			t.Errorf("DNS64 accepted the invalid prefix %q", prefix)
		}
	}
}

func TestDNS64Synthesis(t *testing.T) {
	proxy := NewProxy()
	proxy.listenAddresses = []string{"127.0.0.1:53"}
	proxy.maxClients = 10
	proxy.dns64Prefixes = []string{"64:ff9b::/96"}
	proxy.xTransport = NewXTransport()
	proxy.cloakFile = writeTestFile(t, "cloak.txt", "v4only.example 192.0.2.1\n")
	proxy.cloakTTL = 60
	proxy.blockNameFile = writeTestFile(t, "blocked.txt", "blocked.example\n")
	if err := proxy.InitPluginsGlobals(); err != nil {
		t.Fatal(err)
	}
	p := &PluginDNS64{}
	if err := p.Init(proxy); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		qName     string
		rcode     uint16
		withSOA   bool
		wantRcode uint16
		wantTTL   uint32 // 0 when nothing should be synthesized
	}{
		// Capped by the negative TTL of the SOA (RFC 6147 section 5.1.7).
		{"NODATA", "v4only.example.", dns.RcodeSuccess, true, dns.RcodeSuccess, 25},
		// SERVFAIL counts as an empty answer (RFC 6147 section 5.1.2).
		{"SERVFAIL", "v4only.example.", dns.RcodeServerFailure, false, dns.RcodeSuccess, 60},
		{"NXDOMAIN", "v4only.example.", dns.RcodeNameError, true, dns.RcodeNameError, 0},
		// The blocked name gets a HINFO answer and no A record, so there is nothing to build from.
		{"no A record", "blocked.example.", dns.RcodeSuccess, true, dns.RcodeSuccess, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := dns.NewMsg(tt.qName, dns.TypeAAAA)
			resp := EmptyResponseFromMessage(q)
			resp.Rcode = tt.rcode
			if tt.withSOA {
				resp.Ns = []dns.RR{mustRR("example. 45 IN SOA ns.example. hostmaster.example. 1 60 60 60 25")}
			}
			wantNs := len(resp.Ns)
			st := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
			st.questionMsg = q
			if err := p.Eval(&st, resp); err != nil {
				t.Fatal(err)
			}
			if resp.Rcode != tt.wantRcode {
				t.Errorf("rcode = %d, want %d", resp.Rcode, tt.wantRcode)
			}
			if tt.wantTTL == 0 {
				if len(resp.Answer) != 0 || len(resp.Ns) != wantNs {
					t.Errorf("response was changed: answers=%v ns=%v", resp.Answer, resp.Ns)
				}
				return
			}
			if len(resp.Answer) != 1 {
				t.Fatalf("got %d answers, want 1 synthesized AAAA", len(resp.Answer))
			}
			aaaa, ok := resp.Answer[0].(*dns.AAAA)
			if !ok || aaaa.AAAA.Addr.String() != "64:ff9b::c000:201" || aaaa.Hdr.TTL != tt.wantTTL {
				t.Errorf("synthesized %v, want 64:ff9b::c000:201 with TTL %d", resp.Answer[0], tt.wantTTL)
			}
			// The SOA belonged to the negative answer we just replaced.
			if len(resp.Ns) != 0 {
				t.Errorf("authority section wasn't cleared: %v", resp.Ns)
			}
		})
	}
}
