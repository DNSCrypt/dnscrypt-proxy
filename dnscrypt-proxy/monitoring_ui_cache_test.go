package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/VividCortex/ewma"
	"github.com/gorilla/websocket"
	stamps "github.com/jedisct1/go-dnsstamps"
)

// TestCacheStatisticsAccuracy tests that cache statistics only include
// queries that participate in caching (cache hits + queries that went to a server).
// Blocked queries should be excluded from cache statistics.
func TestCacheStatisticsAccuracy(t *testing.T) {
	// Create a minimal proxy config
	proxy := &Proxy{
		monitoringUI: MonitoringUIConfig{
			Enabled:            true,
			MaxQueryLogEntries: 100,
			MaxMemoryMB:        1,
		},
	}

	// Create monitoring UI and metrics collector
	ui := NewMonitoringUI(proxy)
	if ui == nil {
		t.Fatal("Failed to create monitoring UI")
	}
	mc := ui.metricsCollector

	// Initial state: no cache hits or misses
	if mc.cacheHits != 0 {
		t.Errorf("Initial cacheHits should be 0, got %d", mc.cacheHits)
	}
	if mc.cacheMisses != 0 {
		t.Errorf("Initial cacheMisses should be 0, got %d", mc.cacheMisses)
	}

	// Test case 1: Cache hit - should increment cacheHits
	{
		msg := &dns.Msg{}
		msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}

		addr := net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
		clientAddr := net.Addr(&addr)

		pluginsState := PluginsState{
			requestStart: time.Now(),
			timeout:      5 * time.Second,
			qName:        "example.com.",
			serverName:   "cloudflare",
			clientProto:  "udp",
			clientAddr:   &clientAddr,
			cacheHit:     true, // This is a cache hit
			returnCode:   PluginsReturnCodePass,
		}

		ui.UpdateMetrics(pluginsState, msg)

		if mc.cacheHits != 1 {
			t.Errorf("After cache hit, cacheHits should be 1, got %d", mc.cacheHits)
		}
		if mc.cacheMisses != 0 {
			t.Errorf("After cache hit, cacheMisses should be 0, got %d", mc.cacheMisses)
		}
	}

	// Test case 2: Cache miss with server resolution - should increment cacheMisses
	{
		msg := &dns.Msg{}
		msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example2.com.", Class: dns.ClassINET}}}

		addr := net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
		clientAddr := net.Addr(&addr)

		pluginsState := PluginsState{
			requestStart: time.Now(),
			timeout:      5 * time.Second,
			qName:        "example2.com.",
			serverName:   "cloudflare", // Query went to a server
			clientProto:  "udp",
			clientAddr:   &clientAddr,
			cacheHit:     false, // Cache miss
			returnCode:   PluginsReturnCodePass,
		}

		ui.UpdateMetrics(pluginsState, msg)

		if mc.cacheHits != 1 {
			t.Errorf("After cache miss, cacheHits should still be 1, got %d", mc.cacheHits)
		}
		if mc.cacheMisses != 1 {
			t.Errorf("After cache miss, cacheMisses should be 1, got %d", mc.cacheMisses)
		}
	}

	// Test case 3: Blocked query (REJECT) - should NOT increment either counter
	{
		msg := &dns.Msg{}
		msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "blocked.com.", Class: dns.ClassINET}}}

		addr := net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
		clientAddr := net.Addr(&addr)

		pluginsState := PluginsState{
			requestStart: time.Now(),
			timeout:      5 * time.Second,
			qName:        "blocked.com.",
			serverName:   "-", // No server - query was blocked
			clientProto:  "udp",
			clientAddr:   &clientAddr,
			cacheHit:     false,
			returnCode:   PluginsReturnCodeReject, // Blocked query
		}

		ui.UpdateMetrics(pluginsState, msg)

		// Cache stats should NOT change for blocked queries
		if mc.cacheHits != 1 {
			t.Errorf("After blocked query, cacheHits should still be 1, got %d", mc.cacheHits)
		}
		if mc.cacheMisses != 1 {
			t.Errorf("After blocked query, cacheMisses should still be 1, got %d", mc.cacheMisses)
		}
		if mc.blockCount != 1 {
			t.Errorf("After blocked query, blockCount should be 1, got %d", mc.blockCount)
		}
	}

	// Test case 4: Another blocked query (DROP) - should NOT increment cache counters
	{
		msg := &dns.Msg{}
		msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "dropped.com.", Class: dns.ClassINET}}}

		addr := net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
		clientAddr := net.Addr(&addr)

		pluginsState := PluginsState{
			requestStart: time.Now(),
			timeout:      5 * time.Second,
			qName:        "dropped.com.",
			serverName:   "-", // No server - query was dropped
			clientProto:  "udp",
			clientAddr:   &clientAddr,
			cacheHit:     false,
			returnCode:   PluginsReturnCodeDrop, // Dropped query
		}

		ui.UpdateMetrics(pluginsState, msg)

		// Cache stats should NOT change for dropped queries
		if mc.cacheHits != 1 {
			t.Errorf("After dropped query, cacheHits should still be 1, got %d", mc.cacheHits)
		}
		if mc.cacheMisses != 1 {
			t.Errorf("After dropped query, cacheMisses should still be 1, got %d", mc.cacheMisses)
		}
		if mc.blockCount != 2 {
			t.Errorf("After dropped query, blockCount should be 2, got %d", mc.blockCount)
		}
	}

	// Verify cache hit ratio calculation
	metrics := mc.GetMetrics()
	cacheHitRatio, ok := metrics["cache_hit_ratio"].(float64)
	if !ok {
		t.Fatal("cache_hit_ratio not found in metrics or wrong type")
	}

	// Expected: 1 hit / (1 hit + 1 miss) = 0.5
	expectedRatio := 0.5
	if cacheHitRatio != expectedRatio {
		t.Errorf("Expected cache hit ratio %.2f, got %.2f", expectedRatio, cacheHitRatio)
	}

	// Verify total queries includes all queries (including blocked ones)
	totalQueries, ok := metrics["total_queries"].(uint64)
	if !ok {
		t.Fatal("total_queries not found in metrics or wrong type")
	}
	// We sent 4 queries total (1 cache hit + 1 cache miss + 2 blocked)
	if totalQueries != 4 {
		t.Errorf("Expected total_queries to be 4, got %d", totalQueries)
	}

	// Verify blocked queries count
	blockedQueries, ok := metrics["blocked_queries"].(uint64)
	if !ok {
		t.Fatal("blocked_queries not found in metrics or wrong type")
	}
	if blockedQueries != 2 {
		t.Errorf("Expected blocked_queries to be 2, got %d", blockedQueries)
	}
}

func TestMonitoringUIStartRejectsBadConfig(t *testing.T) {
	for name, cfg := range map[string]MonitoringUIConfig{
		"certificate without a key":     {TLSCertificate: "cert.pem"},
		"prometheus_path on a UI route": {PrometheusEnabled: true, PrometheusPath: "/api/ws"},
	} {
		cfg.Enabled = true
		cfg.ListenAddress = "127.0.0.1:0"
		ui := NewMonitoringUI(&Proxy{monitoringUI: cfg})
		if err := ui.Start(); err == nil {
			_ = ui.Stop()
			t.Errorf("Start() accepted a %s", name)
		}
	}
}

// A bad path used to panic in the HTTP mux or shadow a UI route.
func TestValidatePrometheusPath(t *testing.T) {
	for _, p := range []string{"metrics", "/", "/api/metrics", "/api/ws", "/%61pi/metrics", "/metrics?foo", "/metrics#bar", "/static/foo", "/../metrics", "/bad path", "/{id}"} {
		if validatePrometheusPath(p) == nil {
			t.Errorf("validatePrometheusPath(%q) accepted an invalid path", p)
		}
	}
	if err := validatePrometheusPath("/api/prometheus"); err != nil {
		t.Errorf("validatePrometheusPath(/api/prometheus) = %v, other paths under /api/ should be fine", err)
	}
}

func TestMonitoringUIQueryLogAndResolverHealth(t *testing.T) {
	proxy := NewProxy()
	proxy.monitoringUI = MonitoringUIConfig{
		Enabled:            true,
		EnableQueryLog:     true,
		PrometheusEnabled:  true,
		MaxQueryLogEntries: 100,
		MaxMemoryMB:        1,
	}
	rtt := ewma.NewMovingAverage(10)
	rtt.Set(1)
	proxy.serversInfo.inner = []*ServerInfo{{Name: "dns&1", Proto: stamps.StampProtoTypeDoH, rtt: rtt}}
	ui := NewMonitoringUI(proxy)
	mc := ui.metricsCollector
	logEntriesGauge := func(want string) bool {
		return strings.Contains(mc.generatePrometheusMetrics(), "dnscrypt_proxy_query_log_entries "+want+"\n")
	}

	// The query log is preallocated, so the gauge must count entries, not slots.
	if !logEntriesGauge("0") {
		t.Errorf("empty query log isn't reported as 0 entries:\n%s", mc.generatePrometheusMetrics())
	}

	// Without a timeout, response times used to be capped at 0ms, and a 0ms average was then hidden.
	msg := dns.NewMsg("john's-macbook.local.", dns.TypeA)
	ui.UpdateMetrics(PluginsState{
		qName:        "john's-macbook.local",
		serverName:   "dns&1",
		clientProto:  "udp",
		questionMsg:  msg,
		requestStart: time.Now(),
	}, msg)
	if !logEntriesGauge("1") {
		t.Errorf("query log isn't reported as 1 entry:\n%s", mc.generatePrometheusMetrics())
	}
	metrics := mc.GetMetrics()

	// The web page escapes names itself, so they must reach the JSON unchanged.
	recent, _ := metrics["recent_queries"].([]QueryLogEntry)
	if len(recent) != 1 || recent[0].Domain != "john's-macbook.local" || recent[0].Server != "dns&1" {
		t.Errorf("recent_queries = %+v, want the raw domain and server names", recent)
	}
	health, _ := metrics["resolver_health"].([]map[string]any)
	if len(health) != 1 {
		t.Fatalf("got %d resolver_health entries, want 1", len(health))
	}
	if _, ok := health[0]["avg_response_ms"]; !ok {
		t.Errorf("a 0ms average is missing from resolver_health: %+v", health[0])
	}
}

// ?test=1 used to add a fake query to the stats.
func TestMonitoringUIIgnoresTestQueryParameter(t *testing.T) {
	ui := NewMonitoringUI(&Proxy{monitoringUI: MonitoringUIConfig{Enabled: true}})
	rec := httptest.NewRecorder()
	ui.handleRoot(rec, httptest.NewRequest(http.MethodGet, "/nonexistent?test=1", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /nonexistent?test=1 status = %d, want 404", rec.Code)
	}
	if n := ui.metricsCollector.totalQueries; n != 0 {
		t.Errorf("?test=1 changed totalQueries to %d", n)
	}
}

func TestMonitoringUIQueriesPerSecond(t *testing.T) {
	ui := NewMonitoringUI(&Proxy{monitoringUI: MonitoringUIConfig{Enabled: true}})
	mc := ui.metricsCollector
	setBuckets := func(secs ...int64) {
		mc.countersMutex.Lock()
		defer mc.countersMutex.Unlock()
		mc.qpsBuckets = [qpsWindowSeconds]qpsBucket{}
		for _, sec := range secs {
			mc.qpsBuckets[sec%qpsWindowSeconds] = qpsBucket{sec: sec, count: 1}
		}
	}
	qps := func() float64 {
		v, _ := mc.GetMetrics()["queries_per_second"].(float64)
		return v
	}

	now := time.Now()
	setBuckets(now.Add(-2 * time.Second).Unix())
	if v := qps(); v <= 0 {
		t.Errorf("QPS = %v two seconds after a query, want more than 0", v)
	}
	// A cached nonzero rate must not outlive the traffic.
	setBuckets(now.Add(-10 * time.Second).Unix())
	if v := qps(); v != 0 {
		t.Errorf("QPS = %v once the window has passed, want 0", v)
	}

	// Just after a second boundary, a steady 1 QPS must read 1.0, not 0.8.
	boundary := time.Unix(1700000100, 1_000_000)
	var secs []int64
	for d := int64(1); d < qpsWindowSeconds; d++ {
		secs = append(secs, boundary.Unix()-d)
	}
	setBuckets(secs...)
	mc.countersMutex.Lock()
	mc.startTime = boundary.Add(-time.Minute)
	steady := mc.sampleQPSLocked(boundary)
	mc.countersMutex.Unlock()
	if steady < 0.99 || steady > 1.01 {
		t.Errorf("steady QPS right after a second boundary = %v, want 1.0", steady)
	}
}

func TestMonitoringUIStopClosesWebSockets(t *testing.T) {
	ui := NewMonitoringUI(&Proxy{monitoringUI: MonitoringUIConfig{Enabled: true}})
	srv := httptest.NewServer(http.HandlerFunc(ui.handleWebSocket))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("didn't get the initial metrics: %v", err)
	}
	_ = ui.Stop()
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatal("the WebSocket is still open after Stop()")
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("the WebSocket wasn't closed by Stop(), the read timed out: %v", err)
	}
}
