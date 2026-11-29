package main

import (
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// TestCloakPTRMultipleAddresses checks that cloak_ptr creates a PTR record
// for every address of a name, not only for the first one.
func TestCloakPTRMultipleAddresses(t *testing.T) {
	plugin := &PluginCloak{createPTR: true}
	matcher := NewPatternMatcher()
	rules := "host.test 192.0.2.1\nhost.test 192.0.2.2\nhost.test 2001:db8::1\nhost.test 2001:db8::2\n"
	if err := plugin.loadRules(rules, matcher); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"} {
		arpa, err := reverseAddr(ip)
		if err != nil {
			t.Fatal(err)
		}
		_, _, val := matcher.Eval(strings.TrimSuffix(arpa, "."))
		cloakedName, _ := val.(*CloakedName)
		if cloakedName == nil {
			t.Errorf("no PTR record for %s", ip)
		} else if len(cloakedName.PTR) != 1 || cloakedName.PTR[0] != "host.test." {
			t.Errorf("PTR records for %s: %v, want [host.test.]", ip, cloakedName.PTR)
		}
	}
}

func newTestCloakPlugin(t *testing.T, rules string) *PluginCloak {
	t.Helper()
	p := &PluginCloak{createPTR: true, ttl: 60, patternMatcher: NewPatternMatcher()}
	if err := p.loadRules(rules, p.patternMatcher); err != nil {
		t.Fatal(err)
	}
	return p
}

func cloakAAAA(t *testing.T, p *PluginCloak, proxy *Proxy, name string) *dns.Msg {
	t.Helper()
	st := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
	st.qName = name
	if err := p.Eval(&st, dns.NewMsg(name, dns.TypeAAAA)); err != nil {
		t.Fatal(err)
	}
	return st.synthResponse
}

func isNODATA(m *dns.Msg) bool {
	return m != nil && m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0
}

func TestCloakRejectsSelfLoopWithTrailingDot(t *testing.T) {
	if err := (&PluginCloak{}).loadRules("example.com example.com.\n", NewPatternMatcher()); err == nil {
		t.Fatal("a rule pointing to itself with a trailing dot was accepted")
	}
}

func TestCloakPTRSkipsPatternsAndBadRules(t *testing.T) {
	p := newTestCloakPlugin(t, ".suffix.test 192.0.2.10\n[a-z]*.glob.test 192.0.2.12\nbad[glob.test 192.0.2.13\n= 192.0.2.14\n. 192.0.2.15\n")
	_, _, val := p.patternMatcher.Eval("10.2.0.192.in-addr.arpa")
	if cn, _ := val.(*CloakedName); cn == nil || len(cn.PTR) != 1 || cn.PTR[0] != "suffix.test." {
		t.Errorf("PTR for .suffix.test = %+v, want [suffix.test.]", val)
	}
	for _, arpa := range []string{"12.2.0.192.in-addr.arpa", "13.2.0.192.in-addr.arpa", "14.2.0.192.in-addr.arpa", "15.2.0.192.in-addr.arpa"} {
		if _, _, val := p.patternMatcher.Eval(arpa); val != nil {
			t.Errorf("unexpected PTR record for %s: %+v", arpa, val)
		}
	}
}

func TestCloakAliasToCloakedNameIsAnsweredLocally(t *testing.T) {
	p := newTestCloakPlugin(t, "alias.test host.test\nhost.test 192.0.2.10\n")
	if resp := cloakAAAA(t, p, &Proxy{}, "alias.test"); !isNODATA(resp) {
		t.Errorf("AAAA alias.test = %+v, want NOERROR with no answers", resp)
	}
}

// This used to be a SERVFAIL. A zero negative TTL must not be cached.
func TestCloakTargetWithoutAddressesIsNODATA(t *testing.T) {
	resolver := startUDPDNSResponder(t, func(req *dns.Msg) []*dns.Msg {
		soa := "ipv4only.test. 30 IN SOA ns.ipv4only.test. hostmaster.ipv4only.test. 1 60 60 60 30"
		if req.Question[0].Header().Name == "zero-ttl.test." {
			soa = "zero-ttl.test. 0 IN SOA ns.zero-ttl.test. hostmaster.zero-ttl.test. 1 60 60 60 0"
		}
		resp := EmptyResponseFromMessage(req)
		resp.Ns = []dns.RR{mustRR(soa)}
		return []*dns.Msg{resp}
	})
	xt := NewXTransport()
	xt.mainProto = "udp"
	xt.setInternalResolvers([]string{resolver})
	proxy := &Proxy{xTransport: xt}

	p := newTestCloakPlugin(t, "nodata.test ipv4only.test\nzero.test zero-ttl.test\n")
	for _, name := range []string{"nodata.test", "zero.test"} {
		if resp := cloakAAAA(t, p, proxy, name); !isNODATA(resp) {
			t.Errorf("AAAA %s = %+v, want NOERROR with no answers", name, resp)
		}
	}
	if _, _, val := p.patternMatcher.Eval("zero.test"); val.(*CloakedName).lastUpdate6 != nil {
		t.Error("a NODATA answer with a zero TTL was cached")
	}
}
