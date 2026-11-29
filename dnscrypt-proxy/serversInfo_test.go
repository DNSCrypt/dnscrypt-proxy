package main

import (
	"slices"
	"testing"
	"time"

	"github.com/VividCortex/ewma"
	stamps "github.com/jedisct1/go-dnsstamps"
)

func TestQuestionSizeEstimatorShrinksBackToInitial(t *testing.T) {
	est := NewQuestionSizeEstimator()
	est.blindAdjust()
	if got := est.MinQuestionSize(); got != 2*InitialMinQuestionSize {
		t.Fatalf("after blindAdjust got %d, want %d", got, 2*InitialMinQuestionSize)
	}
	for range 50 {
		est.adjust(120)
	}
	if got := est.MinQuestionSize(); got != InitialMinQuestionSize {
		t.Errorf("after small packets got %d, want %d", got, InitialMinQuestionSize)
	}
}

func serverWithRTT(name string, rtt float64, initialRtt int) *ServerInfo {
	m := ewma.NewMovingAverage(10)
	m.Set(rtt)
	return &ServerInfo{Name: name, rtt: m, initialRtt: initialRtt, lastActionTS: time.Now().Add(-5 * time.Minute)}
}

func TestSortByRttOrdersAllServers(t *testing.T) {
	si := NewServersInfo()
	si.inner = []*ServerInfo{
		serverWithRTT("s40", 40, 40),
		serverWithRTT("s30", 30, 30),
		serverWithRTT("s20", 20, 20),
		serverWithRTT("s5", 5, 5),
	}
	si.sortByRtt()
	var names []string
	for _, s := range si.inner {
		names = append(names, s.Name)
	}
	if want := []string{"s5", "s20", "s30", "s40"}; !slices.Equal(names, want) {
		t.Errorf("sorted order = %v, want %v", names, want)
	}
}

// Otherwise dormant servers would never get another chance.
func TestRecoverDormantServersIgnoresZeroRTT(t *testing.T) {
	si := NewServersInfo()
	dormant := serverWithRTT("dormant", 500, 15)
	si.inner = []*ServerInfo{serverWithRTT("zero", 0, 1), serverWithRTT("fast", 10, 10), dormant}
	si.recoverDormantServers()
	if rtt := dormant.rtt.Value(); rtt >= 500 {
		t.Errorf("dormant server RTT is still %v", rtt)
	}
}

// This must work even when no relay is registered from the sources.
func TestFindFarthestRouteWithInlineRelays(t *testing.T) {
	proxy := NewProxy()
	proxy.serversInfo.registeredServers = []RegisteredServer{{
		name:  "srv1",
		stamp: stamps.ServerStamp{Proto: stamps.StampProtoTypeDNSCrypt, ServerAddrStr: "192.0.2.1:443"},
	}}
	relays := []stamps.ServerStamp{
		{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: "192.0.2.2:443"},
		{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: "198.51.100.1:443"},
	}
	picked := findFarthestRoute(proxy, "srv1", relays)
	if picked == nil || picked.ServerAddrStr != "198.51.100.1:443" {
		t.Fatalf("picked %+v, want the farthest relay 198.51.100.1:443", picked)
	}
}
