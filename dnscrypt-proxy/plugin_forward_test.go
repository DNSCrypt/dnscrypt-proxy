package main

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func mustRR(s string) dns.RR {
	rr, err := dns.New(s)
	if err != nil {
		panic(err)
	}
	return rr
}

// startUDPDNSResponder answers each query on a loopback UDP port with the messages handler returns, in order.
func startUDPDNSResponder(t *testing.T, handler func(req *dns.Msg) []*dns.Msg) string {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, MaxDNSPacketSize)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := &dns.Msg{Data: append([]byte(nil), buf[:n]...)}
			if req.Unpack() != nil {
				continue
			}
			for _, resp := range handler(req) {
				if resp.Pack() == nil {
					_, _ = pc.WriteToUDP(resp.Data, addr)
				}
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestParseForwardFile(t *testing.T) {
	p := &PluginForward{}
	requiresDHCP, entries, err := p.parseForwardFile("internal 192.168.1.1,$DHCP,8.8.8.8\nbad.example not-an-ip\n", false)
	if err != nil {
		t.Fatal(err)
	}
	if !requiresDHCP {
		t.Error("a rule using $DHCP didn't turn on DHCP detection")
	}
	// A rule without a single usable server is dropped at startup.
	if len(entries) != 1 {
		t.Fatalf("got %d rules, want only the valid one", len(entries))
	}
	// Plain addresses share one pool, and keywords come after it as fallbacks.
	if seq := entries[0].sequence; len(seq) != 2 || seq[0].typ != Explicit || seq[1].typ != DHCP {
		t.Errorf("unexpected sequence: %+v", seq)
	}
}

func TestForwardReloadKeepsRouteOnBadEdit(t *testing.T) {
	fwdFile := writeTestFile(t, "forward.txt", "private.lan 192.168.1.1\n")
	p := &PluginForward{}
	if err := p.Init(&Proxy{forwardFile: fwdFile}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fwdFile, []byte("private.lan not-an-ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.PrepareReload(); err == nil {
		t.Fatal("PrepareReload accepted a rule with no valid server")
	}
	if m := p.forwardMap; len(m) != 1 || m[0].domain != "private.lan" || len(m[0].sequence) != 1 ||
		len(m[0].sequence[0].servers) != 1 || m[0].sequence[0].servers[0] != "192.168.1.1:53" {
		t.Errorf("the active route was changed by a failed reload: %+v", m)
	}
}

func TestForwardDirectUDPRejectsSpoofedReplies(t *testing.T) {
	server := startUDPDNSResponder(t, func(req *dns.Msg) []*dns.Msg {
		spoofed := func(tamper func(*dns.Msg)) *dns.Msg {
			m := EmptyResponseFromMessage(req)
			m.Answer = []dns.RR{mustRR("victim.lan. 60 IN A 198.51.100.66")}
			tamper(m)
			return m
		}
		genuine := EmptyResponseFromMessage(req)
		genuine.Answer = []dns.RR{mustRR("victim.lan. 60 IN A 192.0.2.42")}
		return []*dns.Msg{
			spoofed(func(m *dns.Msg) { m.ID ^= 0x1234 }),
			spoofed(func(m *dns.Msg) { m.Response = false }),
			spoofed(func(m *dns.Msg) { m.Opcode = dns.OpcodeNotify }),
			genuine,
		}
	})

	p := &PluginForward{}
	q := dns.NewMsg("victim.lan.", dns.TypeA)
	resp, err := p.exchangeDirect(q, "udp", server, time.Second)
	if err != nil {
		t.Fatalf("exchangeDirect failed: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.Addr.String() != "192.0.2.42" {
		t.Fatalf("got spoofed answer %v, want 192.0.2.42", resp.Answer[0])
	}
}

// Some servers drop the question from truncated replies.
func TestForwardDirectRetriesHeaderOnlyTruncatedReplyOverTCP(t *testing.T) {
	server := startUDPDNSResponder(t, func(req *dns.Msg) []*dns.Msg {
		truncated := new(dns.Msg)
		truncated.ID, truncated.Response, truncated.Opcode, truncated.Truncated = req.ID, true, req.Opcode, true
		return []*dns.Msg{truncated}
	})
	ln, err := net.Listen("tcp", server)
	if err != nil {
		t.Skipf("can't listen on TCP %s: %v", server, err)
	}
	t.Cleanup(func() { ln.Close() })
	answer := mustRR("victim.lan. 60 IN A 192.0.2.42")
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		req := &dns.Msg{Data: make([]byte, binary.BigEndian.Uint16(length[:]))}
		if _, err := io.ReadFull(conn, req.Data); err != nil || req.Unpack() != nil {
			return
		}
		resp := EmptyResponseFromMessage(req)
		resp.Answer = []dns.RR{answer}
		if resp.Pack() != nil {
			return
		}
		binary.BigEndian.PutUint16(length[:], uint16(len(resp.Data)))
		_, _ = conn.Write(append(length[:], resp.Data...))
	}()

	p := &PluginForward{}
	resp, err := p.exchangeDirect(dns.NewMsg("victim.lan.", dns.TypeA), "udp", server, 2*time.Second)
	if err != nil {
		t.Fatalf("exchangeDirect failed: %v", err)
	}
	if resp.Truncated || len(resp.Answer) != 1 {
		t.Fatalf("expected the full answer over TCP, got %+v", resp)
	}
}

// DoH clients usually send ID 0 (RFC 8484).
func TestForwardEvalRandomizesIDAndRestoresClientID(t *testing.T) {
	seenIDs := make(chan uint16, 8)
	server := startUDPDNSResponder(t, func(req *dns.Msg) []*dns.Msg {
		seenIDs <- req.ID
		resp := EmptyResponseFromMessage(req)
		resp.Answer = []dns.RR{mustRR("doh.lan. 60 IN A 192.0.2.99")}
		return []*dns.Msg{resp}
	})

	p := &PluginForward{
		forwardMap: []PluginForwardEntry{{
			domain:   "doh.lan",
			sequence: []SearchSequenceItem{{typ: Explicit, servers: []string{server}}},
		}},
	}
	nonZeroSeen := false
	for range 4 {
		q := dns.NewMsg("doh.lan.", dns.TypeA)
		q.ID = 0
		st := NewPluginsState(&Proxy{timeout: time.Second}, "udp", nil, "udp", time.Now())
		st.qName = "doh.lan"
		if err := p.Eval(&st, q); err != nil {
			t.Fatalf("Eval failed: %v", err)
		}
		if st.synthResponse == nil || st.synthResponse.ID != 0 {
			t.Fatalf("want a response with the client's ID 0, got %+v", st.synthResponse)
		}
		select {
		case id := <-seenIDs:
			nonZeroSeen = nonZeroSeen || id != 0
		default:
			t.Fatal("the query was answered without being forwarded")
		}
	}
	if !nonZeroSeen {
		t.Fatal("every upstream query used ID 0")
	}
}
