package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	iradix "github.com/hashicorp/go-immutable-radix/v2"
	"github.com/k-sone/critbitgo"
)

func TestIPRulesAddressMatching(t *testing.T) {
	tests := []struct {
		name    string
		rule    string
		answer  string
		wantIP  string
		matches bool
	}{
		{"mapped exact", "192.0.2.1", "AAAA ::ffff:192.0.2.1", "192.0.2.1", true},
		{"mapped wildcard", "192.0.2.*", "AAAA ::ffff:192.0.2.1", "192.0.2.1", true},
		{"mapped CIDR", "192.0.2.0/24", "AAAA ::ffff:192.0.2.1", "192.0.2.1", true},
		{"IPv4 exact", "192.0.2.1", "A 192.0.2.1", "192.0.2.1", true},
		{"IPv4 wildcard", "192.0.2.*", "A 192.0.2.1", "192.0.2.1", true},
		{"IPv6 exact", "2001:db8::1", "AAAA 2001:db8::1", "2001:db8::1", true},
		{"IPv6 wildcard", "2001:db8:*", "AAAA 2001:db8::1", "2001:db8::1", true},
		{"IPv6 CIDR", "2001:db8::/32", "AAAA 2001:db8::1", "2001:db8::1", true},
		{"NAT64 well-known prefix", "192.0.2.0/24", "AAAA 64:ff9b::192.0.2.33", "192.0.2.33", true},
		{"NAT64 local-use prefix", "192.0.2.*", "AAAA 64:ff9b:1::192.0.2.33", "192.0.2.33", true},
		{"NAT64 configured prefix", "192.0.2.33", "AAAA 2001:db8:122:c000:2:2100::", "192.0.2.33", true},
		{"mapped nonmatch", "192.0.2.1", "AAAA ::ffff:192.0.2.2", "", false},
		{"mapped wildcard boundary", "192.0.2.*", "AAAA ::ffff:192.0.20.1", "", false},
		{"IPv6 nonmatch", "2001:db8::1", "AAAA 2001:db8::2", "", false},
	}
	for _, tt := range tests {
		for _, allow := range []bool{false, true} {
			kind := "block"
			if allow {
				kind = "allow"
			}
			for _, format := range []string{"tsv", "ltsv"} {
				t.Run(tt.name+"/"+kind+"/"+format, func(t *testing.T) {
					rulesFile := filepath.Join(t.TempDir(), "ips.txt")
					if err := os.WriteFile(rulesFile, []byte(tt.rule+"\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					proxy := &Proxy{allowedIPFile: rulesFile, blockIPFile: rulesFile, pref64: []*net.IPNet{{IP: net.ParseIP("2001:db8:122::"), Mask: net.CIDRMask(48, 128)}}}
					var log bytes.Buffer
					var plugin Plugin
					if allow {
						p := new(PluginAllowedIP)
						if err := p.Init(proxy); err != nil {
							t.Fatal(err)
						}
						p.logger, p.format = &log, format
						plugin = p
					} else {
						p := new(PluginBlockIP)
						if err := p.Init(proxy); err != nil {
							t.Fatal(err)
						}
						p.logger, p.format = &log, format
						plugin = p
					}
					answer, err := dns.New("example.org. 60 IN " + tt.answer)
					if err != nil {
						t.Fatal(err)
					}
					msg := dns.NewMsg("example.org.", dns.RRToType(answer))
					msg.Response = true
					msg.Answer = []dns.RR{answer}
					if err := msg.Pack(); err != nil {
						t.Fatal(err)
					}
					msg = &dns.Msg{Data: msg.Data}
					if err := msg.Unpack(); err != nil {
						t.Fatal(err)
					}
					client := net.Addr(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000})
					state := NewPluginsState(proxy, "udp", &client, "udp", time.Now())
					state.qName = "example.org"
					if err := plugin.Eval(&state, msg); err != nil {
						t.Fatal(err)
					}
					matched := state.action == PluginsActionReject
					if allow {
						matched = state.sessionData["whitelisted"] == true
					}
					if matched != tt.matches {
						t.Errorf("rule %q matched %q: %v, want %v", tt.rule, tt.answer, matched, tt.matches)
					}
					if tt.matches {
						field := "\t" + tt.wantIP + "\n"
						if format == "ltsv" {
							field = "\tip:" + tt.wantIP + "\n"
						}
						if !strings.HasSuffix(log.String(), field) {
							t.Errorf("log %q does not end with %q", log.String(), field)
						}
					} else if log.Len() != 0 {
						t.Errorf("nonmatching rule produced log %q", log.String())
					}
				})
			}
		}
	}
}

// checkIPRulesMatch loads rules as both a block list and an allow list, and expects each answer to be caught by both.
func checkIPRulesMatch(t *testing.T, rules string, answers ...string) {
	t.Helper()
	rulesFile := writeTestFile(t, "ips.txt", rules)
	proxy := &Proxy{blockIPFile: rulesFile, allowedIPFile: rulesFile}
	blockPlugin, allowPlugin := new(PluginBlockIP), new(PluginAllowedIP)
	if err := blockPlugin.Init(proxy); err != nil {
		t.Fatal(err)
	}
	if err := allowPlugin.Init(proxy); err != nil {
		t.Fatal(err)
	}
	for _, answer := range answers {
		rr := mustRR("example.org. 60 IN " + answer)
		msg := dns.NewMsg("example.org.", dns.RRToType(rr))
		msg.Response = true
		msg.Answer = []dns.RR{rr}

		blockState := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
		blockState.qName = "example.org"
		if err := blockPlugin.Eval(&blockState, msg); err != nil {
			t.Fatal(err)
		}
		if blockState.action != PluginsActionReject {
			t.Errorf("block rules didn't match %q", answer)
		}

		allowState := NewPluginsState(proxy, "udp", nil, "udp", time.Now())
		allowState.qName = "example.org"
		if err := allowPlugin.Eval(&allowState, msg); err != nil {
			t.Fatal(err)
		}
		if allowState.sessionData["whitelisted"] != true {
			t.Errorf("allow rules didn't match %q", answer)
		}
	}
}

func TestIPRulesFallBackToShorterWildcard(t *testing.T) {
	checkIPRulesMatch(t, "10.*\n10.1.*\n", "A 10.10.0.1")
}

// "::" must keep its last colon, and a trailing dot after an IPv4 address is still accepted.
func TestIPRulesNormalizeExactAddresses(t *testing.T) {
	checkIPRulesMatch(t, "1.2.3.4.\n::\n2001:db8::\n2001:0db8::1\n", "A 1.2.3.4", "AAAA ::", "AAAA 2001:db8::", "AAAA 2001:db8::1")
}

func TestLoadIPRulesSkipsInvalidExactAddresses(t *testing.T) {
	ips := make(map[string]any)
	if _, err := LoadIPRules("not-an-ip\n1.2.3.4:\n2001:db8::1.\n:::\n2001:db8:::\n", iradix.New[struct{}](), ips, critbitgo.NewNet()); err != nil {
		t.Fatal(err)
	}
	if len(ips) != 0 {
		t.Errorf("invalid exact rules were loaded: %v", ips)
	}
}
