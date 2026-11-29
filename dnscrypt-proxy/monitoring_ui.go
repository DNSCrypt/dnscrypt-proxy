package main

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"

	"codeberg.org/miekg/dns"
	"github.com/gorilla/websocket"
	"github.com/jedisct1/dlog"
)

// MonitoringUIConfig - Configuration for the monitoring UI
type MonitoringUIConfig struct {
	Enabled            bool   `toml:"enabled"`
	ListenAddress      string `toml:"listen_address"`
	Username           string `toml:"username"`
	Password           string `toml:"password"`
	TLSCertificate     string `toml:"tls_certificate"`
	TLSKey             string `toml:"tls_key"`
	EnableQueryLog     bool   `toml:"enable_query_log"`
	PrivacyLevel       int    `toml:"privacy_level"`         // 0: show all details, 1: anonymize client IPs, 2: aggregate only (no individual queries or domains)
	MaxQueryLogEntries int    `toml:"max_query_log_entries"` // Maximum number of recent queries to keep in memory (default: 100)
	MaxMemoryMB        int    `toml:"max_memory_mb"`         // Maximum memory usage in MB for recent queries (default: 1MB)
	PrometheusEnabled  bool   `toml:"prometheus_enabled"`    // Enable Prometheus metrics endpoint
	PrometheusPath     string `toml:"prometheus_path"`       // Path for Prometheus metrics endpoint (default: /metrics)
}

const (
	maxTopDomains    = 1000
	qpsWindowSeconds = 5
)

type qpsBucket struct {
	sec   int64
	count uint64
}

// MetricsCollector - Collects and stores metrics for the monitoring UI
type MetricsCollector struct {
	// Split locks for better concurrency
	countersMutex   sync.RWMutex // For totalQueries, cacheHits, cacheMisses, blockCount, QPS
	serverMutex     sync.RWMutex // For serverResponseTime, serverQueryCount
	domainMutex     sync.RWMutex // For topDomains
	queryLogMutex   sync.RWMutex // For recentQueries
	queryTypesMutex sync.RWMutex // For queryTypes

	startTime          time.Time
	totalQueries       uint64
	qpsBuckets         [qpsWindowSeconds]qpsBucket
	cacheHits          uint64
	cacheMisses        uint64
	blockCount         uint64
	queryTypes         map[string]uint64
	responseTimeSum    uint64
	responseTimeCount  uint64
	serverResponseTime map[string]uint64
	serverQueryCount   map[string]uint64
	topDomains         map[string]uint64
	recentQueries      []QueryLogEntry // ring buffer
	recentHead         int
	recentCount        int
	maxMemoryBytes     int64
	currentMemoryBytes int64
	privacyLevel       int

	// Caching for expensive calculations
	cacheMutex      sync.RWMutex
	cachedMetrics   map[string]any
	cacheLastUpdate time.Time
	cacheTTL        time.Duration
	cacheGeneration uint64

	// Prometheus metrics (optional)
	prometheusEnabled bool

	// Runtime context
	proxy *Proxy
}

// QueryLogEntry - Entry for the query log
type QueryLogEntry struct {
	Timestamp    time.Time `json:"timestamp"`
	ClientIP     string    `json:"client_ip"`
	Domain       string    `json:"domain"`
	Type         string    `json:"type"`
	ResponseCode string    `json:"response_code"`
	ResponseTime int64     `json:"response_time"`
	Server       string    `json:"server"`
	CacheHit     bool      `json:"cache_hit"`
}

const queryLogSlotBytes = int64(unsafe.Sizeof(QueryLogEntry{}))

func (q *QueryLogEntry) StringMemoryUsage() int64 {
	return int64(len(q.ClientIP) +
		len(q.Domain) +
		len(q.Type) +
		len(q.ResponseCode) +
		len(q.Server))
}

// EstimateMemoryUsage estimates the memory usage of a QueryLogEntry in bytes
func (q *QueryLogEntry) EstimateMemoryUsage() int64 {
	return queryLogSlotBytes + q.StringMemoryUsage()
}

type resolverSnapshot struct {
	name           string
	proto          string
	total          uint64
	failed         uint64
	success        float64
	avgObservedMs  float64
	hasAvgObserved bool
	lastUpdate     time.Time
	lastAction     time.Time
	status         string
	score          float64
	ageSeconds     float64
}

type wsClient struct {
	conn      *websocket.Conn
	send      chan *websocket.PreparedMessage
	pongCh    chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (c *wsClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		// Skip the TLS close notification, which can block on a client that stopped reading.
		nc := c.conn.NetConn()
		if tc, ok := nc.(*tls.Conn); ok {
			nc = tc.NetConn()
		}
		_ = nc.Close()
		_ = c.conn.Close()
	})
}

func (c *wsClient) enqueue(pm *websocket.PreparedMessage) {
	select {
	case c.send <- pm:
	default:
		// Drop an unread older snapshot.
		select {
		case <-c.send:
		default:
		}
		select {
		case c.send <- pm:
		default:
		}
	}
}

// MonitoringUI - Handles the monitoring UI
type MonitoringUI struct {
	config           MonitoringUIConfig
	metricsCollector *MetricsCollector
	lifecycleMu      sync.Mutex
	httpServer       *http.Server
	upgrader         websocket.Upgrader
	clients          map[*wsClient]struct{}
	clientsMutex     sync.Mutex
	stopped          bool
	stopCh           chan struct{}
	proxy            *Proxy

	// WebSocket broadcast rate limiting
	broadcastCh       chan struct{}
	broadcastMinDelay time.Duration

	// Prometheus metrics
	prometheusPath string
}

func validatePrometheusPath(p string) error {
	if len(p) == 0 || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("invalid prometheus_path %q: must start with '/'", p)
	}
	if strings.ContainsAny(p, "%?#") || strings.Contains(p, "//") {
		return fmt.Errorf("invalid prometheus_path %q: must be a clean, unescaped path without query or fragment", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("invalid prometheus_path %q: must not contain dot segments", p)
		}
	}
	for _, r := range p {
		if unicode.IsSpace(r) || r == '{' || r == '}' {
			return fmt.Errorf("invalid prometheus_path %q: contains disallowed character %q", p, r)
		}
	}
	if p == "/" || p == "/api/metrics" || p == "/api/ws" || p == "/static" || strings.HasPrefix(p, "/static/") {
		return fmt.Errorf("invalid prometheus_path %q: conflicts with built-in monitoring UI route", p)
	}
	return nil
}

// NewMonitoringUI - Creates a new monitoring UI
func NewMonitoringUI(proxy *Proxy) *MonitoringUI {
	dlog.Debugf("Creating new monitoring UI instance")

	if proxy == nil {
		dlog.Errorf("Proxy is nil in NewMonitoringUI")
		return nil
	}

	// Set defaults for memory limits if not configured
	maxEntries := proxy.monitoringUI.MaxQueryLogEntries
	if maxEntries <= 0 {
		maxEntries = 100
	}
	maxMemoryMB := proxy.monitoringUI.MaxMemoryMB
	if maxMemoryMB <= 0 {
		maxMemoryMB = 1
	}
	maxMemoryBytes := int64(maxMemoryMB) * 1024 * 1024
	const estimatedEntryBytes = queryLogSlotBytes + 128 // with room for the strings
	ringCap := maxEntries
	if maxByMem := int(maxMemoryBytes / estimatedEntryBytes); maxByMem < ringCap {
		ringCap = maxByMem
	}

	// Initialize metrics collector
	metricsCollector := &MetricsCollector{
		startTime:          time.Now(),
		queryTypes:         make(map[string]uint64),
		serverResponseTime: make(map[string]uint64),
		serverQueryCount:   make(map[string]uint64),
		topDomains:         make(map[string]uint64),
		recentQueries:      make([]QueryLogEntry, ringCap),
		maxMemoryBytes:     maxMemoryBytes,
		currentMemoryBytes: int64(ringCap) * queryLogSlotBytes,
		privacyLevel:       proxy.monitoringUI.PrivacyLevel,
		// Initialize caching with 1 second TTL
		cacheTTL:      time.Second,
		cachedMetrics: make(map[string]any),
		// Initialize Prometheus
		prometheusEnabled: proxy.monitoringUI.PrometheusEnabled,
		proxy:             proxy,
	}

	dlog.Debugf("Metrics collector initialized with privacy level: %d", metricsCollector.privacyLevel)

	// Create and return the monitoring UI instance
	return &MonitoringUI{
		config:           proxy.monitoringUI,
		metricsCollector: metricsCollector,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			CheckOrigin: func(r *http.Request) bool {
				origin := r.Header.Get("Origin")
				if origin == "" {
					return true // Allow requests without Origin header (direct connections)
				}
				originURL, err := url.Parse(origin)
				if err != nil || originURL.User != nil || originURL.Host == "" ||
					originURL.Path != "" || originURL.RawQuery != "" || originURL.Fragment != "" {
					return false
				}
				return originURL.Scheme == requestScheme(r) && strings.EqualFold(originURL.Host, r.Host)
			},
		},
		clients:     make(map[*wsClient]struct{}),
		stopCh:      make(chan struct{}),
		broadcastCh: make(chan struct{}, 1),
		proxy:       proxy,
		// Initialize broadcast rate limiting with 100ms minimum delay
		broadcastMinDelay: 100 * time.Millisecond,
		// Initialize Prometheus path
		prometheusPath: func() string {
			if proxy.monitoringUI.PrometheusPath != "" {
				return proxy.monitoringUI.PrometheusPath
			}
			return "/metrics"
		}(),
	}
}

// Start - Starts the monitoring UI
func (ui *MonitoringUI) Start() error {
	if !ui.config.Enabled {
		return nil
	}

	if (ui.config.TLSCertificate != "") != (ui.config.TLSKey != "") {
		return errors.New("both tls_certificate and tls_key must be set to enable TLS for the monitoring UI")
	}

	if ui.metricsCollector.prometheusEnabled {
		if err := validatePrometheusPath(ui.prometheusPath); err != nil {
			return err
		}
	}

	// Setup HTTP server
	mux := http.NewServeMux()
	mux.HandleFunc("/", ui.handleRoot)
	mux.HandleFunc("/api/metrics", ui.handleMetrics)
	mux.HandleFunc("/api/ws", ui.handleWebSocket)
	mux.HandleFunc("/static/monitoring.js", ui.handleStaticJS)
	mux.HandleFunc("/static/", ui.handleStatic)

	// Add Prometheus endpoint if enabled
	if ui.metricsCollector.prometheusEnabled {
		mux.HandleFunc(ui.prometheusPath, ui.handlePrometheus)
		dlog.Debugf("Prometheus metrics endpoint enabled at %s", ui.prometheusPath)
	}

	ui.lifecycleMu.Lock()
	if ui.httpServer != nil || ui.stopped {
		ui.lifecycleMu.Unlock()
		return nil
	}

	srv := &http.Server{
		Addr:         ui.config.ListenAddress,
		Handler:      ui.basicAuthMiddleware(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	ui.httpServer = srv
	ui.lifecycleMu.Unlock()

	go ui.broadcastLoop()

	// Start HTTP server
	go func() {
		var err error
		if ui.config.TLSCertificate != "" && ui.config.TLSKey != "" {
			dlog.Noticef("Starting monitoring UI on https://%s", ui.config.ListenAddress)
			err = srv.ListenAndServeTLS(ui.config.TLSCertificate, ui.config.TLSKey)
		} else {
			dlog.Noticef("Starting monitoring UI on http://%s", ui.config.ListenAddress)
			err = srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			dlog.Errorf("Monitoring UI server error: %v", err)
		}
	}()

	return nil
}

// Stop - Stops the monitoring UI
func (ui *MonitoringUI) Stop() error {
	ui.lifecycleMu.Lock()
	defer ui.lifecycleMu.Unlock()
	if ui.stopped {
		return nil
	}
	close(ui.stopCh)
	ui.clientsMutex.Lock()
	ui.stopped = true
	clients := slices.Collect(maps.Keys(ui.clients))
	clear(ui.clients)
	ui.clientsMutex.Unlock()
	for _, c := range clients {
		c.close()
	}
	if ui.httpServer != nil {
		return ui.httpServer.Close()
	}
	return nil
}

// UpdateMetrics - Updates metrics with a new query
func (ui *MonitoringUI) UpdateMetrics(pluginsState PluginsState, msg *dns.Msg) {
	if !ui.config.Enabled {
		return
	}

	mc := ui.metricsCollector
	now := time.Now()

	// Update counters (total queries, cache, QPS) - separate lock
	mc.countersMutex.Lock()
	mc.totalQueries++

	sec := now.Unix()
	idx := ((sec % qpsWindowSeconds) + qpsWindowSeconds) % qpsWindowSeconds
	if mc.qpsBuckets[idx].sec != sec {
		mc.qpsBuckets[idx] = qpsBucket{sec: sec, count: 1}
	} else {
		mc.qpsBuckets[idx].count++
	}

	// Update cache hits/misses
	// Only count cache statistics for queries that participate in caching:
	// - Cache hits (cacheHit == true)
	// - Cache misses (queries that went to a DNS server: serverName != "-")
	// This excludes blocked queries (REJECT/DROP) that never reach the cache or server
	shouldCountCacheStats := pluginsState.cacheHit || pluginsState.serverName != "-"
	if shouldCountCacheStats {
		if pluginsState.cacheHit {
			mc.cacheHits++
		} else {
			mc.cacheMisses++
		}
	}

	// Update blocked queries count
	// Only count truly blocked queries: REJECT (blocked by name/IP) and DROP (dropped)
	// CLOAK is not counted as it redirects queries rather than blocking them
	if pluginsState.returnCode == PluginsReturnCodeReject ||
		pluginsState.returnCode == PluginsReturnCodeDrop {
		mc.blockCount++
	}
	mc.countersMutex.Unlock()

	// Update query types - separate lock
	if msg != nil && len(msg.Question) > 0 {
		question := msg.Question[0]
		rrType := dns.RRToType(question)
		qType, ok := dns.TypeToString[rrType]
		if !ok {
			qType = fmt.Sprintf("%d", rrType)
		}
		mc.queryTypesMutex.Lock()
		mc.queryTypes[qType]++
		mc.queryTypesMutex.Unlock()
	} else {
		dlog.Debugf("No question in message or message is nil")
	}

	// Update response time - back to counters lock
	elapsedDuration := time.Since(pluginsState.requestStart)
	if elapsedDuration < 0 {
		elapsedDuration = 0
	}
	// Cap at timeout to handle system sleep/suspend
	if pluginsState.timeout > 0 && elapsedDuration > pluginsState.timeout {
		elapsedDuration = pluginsState.timeout
	}
	responseTime := elapsedDuration.Milliseconds()
	mc.countersMutex.Lock()
	mc.responseTimeSum += uint64(responseTime)
	mc.responseTimeCount++
	mc.countersMutex.Unlock()

	// Update server stats - separate lock
	if pluginsState.serverName != "" && pluginsState.serverName != "-" {
		mc.serverMutex.Lock()
		mc.serverQueryCount[pluginsState.serverName]++
		mc.serverResponseTime[pluginsState.serverName] += uint64(responseTime)
		mc.serverMutex.Unlock()
	}

	// Update top domains - separate lock
	if mc.privacyLevel < 2 {
		// Store domain name directly - no sanitization needed for internal metrics
		domainName := pluginsState.qName
		mc.domainMutex.Lock()
		if _, found := mc.topDomains[domainName]; !found && len(mc.topDomains) >= maxTopDomains {
			mc.pruneTopDomainsLocked()
		}
		mc.topDomains[domainName]++
		mc.domainMutex.Unlock()
	}

	// Update recent queries if enabled, but only if privacy level < 2
	if ui.config.EnableQueryLog && mc.privacyLevel < 2 {
		var clientIP string
		if mc.privacyLevel >= 1 {
			clientIP = "anonymized"
		} else if pluginsState.clientAddr != nil {
			switch pluginsState.clientProto {
			case "udp":
				if udpAddr, ok := (*pluginsState.clientAddr).(*net.UDPAddr); ok && udpAddr != nil {
					clientIP = udpAddr.IP.String()
				} else {
					clientIP = "unknown-udp"
				}
			case "tcp", "local_doh":
				if tcpAddr, ok := (*pluginsState.clientAddr).(*net.TCPAddr); ok && tcpAddr != nil {
					clientIP = tcpAddr.IP.String()
				} else {
					clientIP = "unknown-tcp"
				}
			default:
				clientIP = "internal"
			}
		} else {
			clientIP = "no-client-addr"
		}

		returnCode, ok := PluginsReturnCodeToString[pluginsState.returnCode]
		if !ok {
			returnCode = fmt.Sprintf("%d", pluginsState.returnCode)
		}

		var qType string
		if msg != nil && len(msg.Question) > 0 {
			var ok bool
			qType, ok = dns.TypeToString[dns.RRToType(msg.Question[0])]
			if !ok {
				qType = fmt.Sprintf("%d", dns.RRToType(msg.Question[0]))
			}
		} else {
			qType = "unknown"
		}

		entry := QueryLogEntry{
			Timestamp:    now,
			ClientIP:     clientIP,
			Domain:       pluginsState.qName,
			Type:         qType,
			ResponseCode: returnCode,
			ResponseTime: responseTime,
			Server:       pluginsState.serverName,
			CacheHit:     pluginsState.cacheHit,
		}

		mc.queryLogMutex.Lock()
		ringCap := len(mc.recentQueries)
		entryStrBytes := entry.StringMemoryUsage()
		backingBytes := int64(ringCap) * queryLogSlotBytes
		if ringCap > 0 && backingBytes+entryStrBytes <= mc.maxMemoryBytes {
			for mc.recentCount > 0 && (mc.recentCount >= ringCap || mc.currentMemoryBytes+entryStrBytes > mc.maxMemoryBytes) {
				oldEntry := mc.recentQueries[mc.recentHead]
				mc.recentQueries[mc.recentHead] = QueryLogEntry{}
				mc.recentHead = (mc.recentHead + 1) % ringCap
				mc.recentCount--
				mc.currentMemoryBytes -= oldEntry.StringMemoryUsage()
			}
			tail := (mc.recentHead + mc.recentCount) % ringCap
			mc.recentQueries[tail] = entry
			mc.recentCount++
			mc.currentMemoryBytes += entryStrBytes
		}

		mc.queryLogMutex.Unlock()
	}

	// After all the updates, so that a snapshot taken mid-update doesn't stay cached.
	mc.invalidateCache()

	// Broadcast updates to WebSocket clients (rate limited)
	ui.scheduleBroadcast()
}

func (mc *MetricsCollector) sampleQPSLocked(now time.Time) float64 {
	sec := now.Unix()
	var sum uint64
	for _, b := range mc.qpsBuckets {
		if b.sec > 0 && sec-b.sec >= 0 && sec-b.sec < qpsWindowSeconds {
			sum += b.count
		}
	}
	if sum == 0 {
		return 0
	}
	window := float64(qpsWindowSeconds-1) + float64(now.Nanosecond())/1e9
	if elapsed := now.Sub(mc.startTime).Seconds(); elapsed < window {
		window = elapsed
	}
	if window < 1.0 {
		window = 1.0
	}
	return float64(sum) / window
}

func (mc *MetricsCollector) pruneTopDomainsLocked() {
	type domainCount struct {
		domain string
		count  uint64
	}
	counts := make([]domainCount, 0, len(mc.topDomains))
	for domain, hits := range mc.topDomains {
		counts = append(counts, domainCount{domain, hits})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].count != counts[j].count {
			return counts[i].count > counts[j].count
		}
		return counts[i].domain < counts[j].domain
	})
	for _, dc := range counts[maxTopDomains/2:] {
		delete(mc.topDomains, dc.domain)
	}
}

// generatePrometheusMetrics - Generates Prometheus-formatted metrics
func (mc *MetricsCollector) generatePrometheusMetrics() string {
	if !mc.prometheusEnabled {
		return ""
	}

	now := time.Now()
	mc.countersMutex.RLock()
	totalQueries := mc.totalQueries
	queriesPerSecond := mc.sampleQPSLocked(now)
	cacheHits := mc.cacheHits
	cacheMisses := mc.cacheMisses
	blockCount := mc.blockCount
	responseTimeSum := mc.responseTimeSum
	responseTimeCount := mc.responseTimeCount
	startTime := mc.startTime
	mc.countersMutex.RUnlock()

	// Calculate derived metrics
	var avgResponseTime float64
	if responseTimeCount > 0 {
		avgResponseTime = float64(responseTimeSum) / float64(responseTimeCount)
	}

	var cacheHitRatio float64
	totalCacheQueries := cacheHits + cacheMisses
	if totalCacheQueries > 0 {
		cacheHitRatio = float64(cacheHits) / float64(totalCacheQueries)
	}

	uptime := time.Since(startTime).Seconds()

	var result strings.Builder

	// Write help and type information for each metric
	result.WriteString("# HELP dnscrypt_proxy_build_info A metric with a constant '1' value labeled by version, goversion from which dnscrypt_proxy was built, and the goos and goarch for the build.\n")
	result.WriteString("# TYPE dnscrypt_proxy_build_info gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_build_info{goarch=\"%s\", goos=\"%s\", goversion=\"%s\", version=\"%s\"} 1\n", runtime.GOARCH, runtime.GOOS, runtime.Version(), AppVersion))

	result.WriteString("# HELP dnscrypt_proxy_queries_total Total number of DNS queries processed\n")
	result.WriteString("# TYPE dnscrypt_proxy_queries_total counter\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_queries_total %d\n", totalQueries))

	result.WriteString("# HELP dnscrypt_proxy_queries_per_second Current queries per second rate\n")
	result.WriteString("# TYPE dnscrypt_proxy_queries_per_second gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_queries_per_second %.2f\n", queriesPerSecond))

	result.WriteString("# HELP dnscrypt_proxy_uptime_seconds Uptime in seconds\n")
	result.WriteString("# TYPE dnscrypt_proxy_uptime_seconds counter\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_uptime_seconds %.0f\n", uptime))

	result.WriteString("# HELP dnscrypt_proxy_cache_hits_total Total number of cache hits\n")
	result.WriteString("# TYPE dnscrypt_proxy_cache_hits_total counter\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_cache_hits_total %d\n", cacheHits))

	result.WriteString("# HELP dnscrypt_proxy_cache_misses_total Total number of cache misses\n")
	result.WriteString("# TYPE dnscrypt_proxy_cache_misses_total counter\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_cache_misses_total %d\n", cacheMisses))

	result.WriteString("# HELP dnscrypt_proxy_cache_hit_ratio Current cache hit ratio\n")
	result.WriteString("# TYPE dnscrypt_proxy_cache_hit_ratio gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_cache_hit_ratio %.4f\n", cacheHitRatio))

	result.WriteString("# HELP dnscrypt_proxy_blocked_queries_total Total number of blocked queries\n")
	result.WriteString("# TYPE dnscrypt_proxy_blocked_queries_total counter\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_blocked_queries_total %d\n", blockCount))

	result.WriteString("# HELP dnscrypt_proxy_response_time_average_ms Average response time in milliseconds\n")
	result.WriteString("# TYPE dnscrypt_proxy_response_time_average_ms gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_response_time_average_ms %.2f\n", avgResponseTime))

	// Add server-specific metrics
	mc.serverMutex.RLock()
	result.WriteString("# HELP dnscrypt_proxy_server_queries_total Total queries per server\n")
	result.WriteString("# TYPE dnscrypt_proxy_server_queries_total counter\n")
	for server, count := range mc.serverQueryCount {
		// For Prometheus labels, escape quotes and backslashes to prevent label injection
		escapedServer := strings.ReplaceAll(strings.ReplaceAll(server, "\\", "\\\\"), "\"", "\\\"")
		result.WriteString(fmt.Sprintf("dnscrypt_proxy_server_queries_total{server=\"%s\"} %d\n", escapedServer, count))
	}

	result.WriteString("# HELP dnscrypt_proxy_server_response_time_average_ms Average response time per server in milliseconds\n")
	result.WriteString("# TYPE dnscrypt_proxy_server_response_time_average_ms gauge\n")
	for server, count := range mc.serverQueryCount {
		if count > 0 {
			avgTime := float64(mc.serverResponseTime[server]) / float64(count)
			// For Prometheus labels, escape quotes and backslashes to prevent label injection
			escapedServer := strings.ReplaceAll(strings.ReplaceAll(server, "\\", "\\\\"), "\"", "\\\"")
			result.WriteString(fmt.Sprintf("dnscrypt_proxy_server_response_time_average_ms{server=\"%s\"} %.2f\n", escapedServer, avgTime))
		}
	}
	mc.serverMutex.RUnlock()

	// Add query type metrics
	mc.queryTypesMutex.RLock()
	result.WriteString("# HELP dnscrypt_proxy_query_type_total Total queries per DNS record type\n")
	result.WriteString("# TYPE dnscrypt_proxy_query_type_total counter\n")
	for qtype, count := range mc.queryTypes {
		// DNS query types are safe alphanumeric values, no escaping needed
		result.WriteString(fmt.Sprintf("dnscrypt_proxy_query_type_total{type=\"%s\"} %d\n", qtype, count))
	}
	mc.queryTypesMutex.RUnlock()

	// Add memory usage metrics if available
	mc.queryLogMutex.RLock()
	queryLogEntries := mc.recentCount
	memoryUsage := mc.currentMemoryBytes
	mc.queryLogMutex.RUnlock()

	result.WriteString("# HELP dnscrypt_proxy_query_log_entries Current number of query log entries in memory\n")
	result.WriteString("# TYPE dnscrypt_proxy_query_log_entries gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_query_log_entries %d\n", queryLogEntries))

	result.WriteString("# HELP dnscrypt_proxy_memory_usage_bytes Current memory usage in bytes for query logs\n")
	result.WriteString("# TYPE dnscrypt_proxy_memory_usage_bytes gauge\n")
	result.WriteString(fmt.Sprintf("dnscrypt_proxy_memory_usage_bytes %d\n", memoryUsage))

	return result.String()
}

func determineResolverStatus(total uint64, successRate float64, lastUpdate, lastAction, now time.Time) string {
	staleThreshold := 5 * time.Minute
	refTime := lastUpdate
	if refTime.IsZero() {
		refTime = lastAction
	}

	if total == 0 {
		if refTime.IsZero() {
			return "idle"
		}
		if !refTime.IsZero() && now.Sub(refTime) > staleThreshold {
			return "stale"
		}
		return "warming"
	}

	status := "healthy"
	switch {
	case successRate >= 0.97:
		status = "healthy"
	case successRate >= 0.9:
		status = "degraded"
	default:
		status = "failing"
	}

	if !refTime.IsZero() && now.Sub(refTime) > staleThreshold {
		status = "stale"
	}

	return status
}

func resolverStatusRank(status string) int {
	switch status {
	case "failing":
		return 0
	case "degraded":
		return 1
	case "stale":
		return 2
	case "warming":
		return 3
	case "healthy":
		return 4
	case "idle":
		return 5
	default:
		return 6
	}
}

func (mc *MetricsCollector) collectResolverSnapshots() ([]resolverSnapshot, map[string]resolverSnapshot) {
	snapshots := make([]resolverSnapshot, 0)
	index := make(map[string]resolverSnapshot)

	if mc.proxy == nil {
		return snapshots, index
	}

	mc.proxy.serversInfo.RLock()
	defer mc.proxy.serversInfo.RUnlock()

	now := time.Now()
	for _, server := range mc.proxy.serversInfo.inner {
		if server == nil {
			continue
		}

		total := server.totalQueries
		failed := server.failedQueries
		successRate := 1.0
		if total > 0 {
			successRate = float64(total-failed) / float64(total)
		}

		lastUpdate := server.lastUpdateTime
		lastAction := server.lastActionTS
		score := mc.proxy.serversInfo.calculateServerScore(server)
		status := determineResolverStatus(total, successRate, lastUpdate, lastAction, now)
		ageSeconds := -1.0
		refTime := lastUpdate
		if refTime.IsZero() {
			refTime = lastAction
		}
		if !refTime.IsZero() {
			ageSeconds = now.Sub(refTime).Seconds()
		}

		snapshot := resolverSnapshot{
			name:       server.Name,
			proto:      server.Proto.String(),
			total:      total,
			failed:     failed,
			success:    successRate,
			lastUpdate: lastUpdate,
			lastAction: lastAction,
			status:     status,
			score:      score,
			ageSeconds: ageSeconds,
		}

		snapshots = append(snapshots, snapshot)
		index[server.Name] = snapshot
	}

	sort.Slice(snapshots, func(i, j int) bool {
		if rankI, rankJ := resolverStatusRank(snapshots[i].status), resolverStatusRank(snapshots[j].status); rankI != rankJ {
			return rankI < rankJ
		}
		if snapshots[i].score != snapshots[j].score {
			return snapshots[i].score > snapshots[j].score
		}
		return snapshots[i].name < snapshots[j].name
	})

	return snapshots, index
}

func (mc *MetricsCollector) collectCacheStats(cacheHitRatio float64, cacheHits, cacheMisses uint64) map[string]any {
	stats := map[string]any{
		"enabled":         false,
		"configured_size": 0,
		"entries":         0,
		"capacity":        0,
		"cache_hit_ratio": cacheHitRatio,
		"cache_hits":      cacheHits,
		"cache_misses":    cacheMisses,
	}

	if mc.proxy == nil {
		return stats
	}

	stats["enabled"] = mc.proxy.cache
	stats["configured_size"] = mc.proxy.cacheSize
	stats["max_ttl"] = mc.proxy.cacheMaxTTL
	stats["min_ttl"] = mc.proxy.cacheMinTTL
	stats["neg_max_ttl"] = mc.proxy.cacheNegMaxTTL
	stats["neg_min_ttl"] = mc.proxy.cacheNegMinTTL

	if cachedResponses != nil {
		stats["entries"] = cachedResponses.Len()
		stats["capacity"] = cachedResponses.Capacity()
	}

	return stats
}

func (mc *MetricsCollector) collectSourceRefresh() []map[string]any {
	if mc.proxy == nil || len(mc.proxy.sources) == 0 {
		return nil
	}

	results := make([]map[string]any, 0, len(mc.proxy.sources))
	now := time.Now()

	for _, source := range mc.proxy.sources {
		if source == nil {
			continue
		}

		source.RLock()
		name := source.name
		cacheFile := source.cacheFile
		nextRefresh := source.refresh
		cacheTTL := source.cacheTTL
		source.RUnlock()

		var lastRefresh time.Time
		var errorMessage string
		if cacheFile != "" {
			if fi, err := os.Stat(cacheFile); err == nil {
				lastRefresh = fi.ModTime()
			} else {
				errorMessage = err.Error()
			}
		}

		ageSeconds := -1.0
		if !lastRefresh.IsZero() {
			ageSeconds = now.Sub(lastRefresh).Seconds()
		}

		status := "ok"
		switch {
		case errorMessage != "":
			status = "error"
		case lastRefresh.IsZero():
			status = "unknown"
		case !nextRefresh.IsZero() && nextRefresh.Before(now):
			status = "due"
		case cacheTTL > 0 && lastRefresh.Add(cacheTTL).Before(now):
			status = "stale"
		}

		entry := map[string]any{
			"name":        name,
			"cache_file":  cacheFile,
			"age_seconds": ageSeconds,
			"status":      status,
		}
		if !lastRefresh.IsZero() {
			entry["last_refresh"] = lastRefresh
		}
		if !nextRefresh.IsZero() {
			entry["next_refresh"] = nextRefresh
		}
		if errorMessage != "" {
			entry["error"] = errorMessage
		}

		results = append(results, entry)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i]["name"].(string) < results[j]["name"].(string)
	})

	return results
}

// invalidateCache - Marks the cache as stale (call when data changes)
func (mc *MetricsCollector) invalidateCache() {
	mc.cacheMutex.Lock()
	mc.cacheGeneration++
	mc.cacheLastUpdate = time.Time{} // Zero time to force refresh
	mc.cacheMutex.Unlock()
}

// GetMetrics - Returns the current metrics
func (mc *MetricsCollector) GetMetrics() map[string]any {
	now := time.Now()
	mc.cacheMutex.RLock()
	gen := mc.cacheGeneration
	cached := mc.cachedMetrics
	fresh := cached != nil && time.Since(mc.cacheLastUpdate) < mc.cacheTTL
	mc.cacheMutex.RUnlock()
	if fresh {
		// A cached nonzero rate goes stale as soon as traffic stops.
		cachedQPS, _ := cached["queries_per_second"].(float64)
		if cachedQPS == 0 {
			return cached
		}
		mc.countersMutex.RLock()
		currentQPS := mc.sampleQPSLocked(now)
		mc.countersMutex.RUnlock()
		if currentQPS > 0 {
			return cached
		}
	}

	// Read basic counters first
	mc.countersMutex.RLock()
	totalQueries := mc.totalQueries
	queriesPerSecond := mc.sampleQPSLocked(now)
	cacheHits := mc.cacheHits
	cacheMisses := mc.cacheMisses
	blockCount := mc.blockCount
	responseTimeSum := mc.responseTimeSum
	responseTimeCount := mc.responseTimeCount
	startTime := mc.startTime
	mc.countersMutex.RUnlock()

	// Calculate average response time
	var avgResponseTime float64
	if responseTimeCount > 0 {
		avgResponseTime = float64(responseTimeSum) / float64(responseTimeCount)
	}

	// Calculate cache hit ratio (as decimal 0-1, not percentage)
	var cacheHitRatio float64
	totalCacheQueries := cacheHits + cacheMisses
	if totalCacheQueries > 0 {
		cacheHitRatio = float64(cacheHits) / float64(totalCacheQueries)
	}

	cacheStats := mc.collectCacheStats(cacheHitRatio, cacheHits, cacheMisses)
	resolverSnapshots, resolverIndex := mc.collectResolverSnapshots()

	// Update resolver snapshots with observed average response times.
	mc.serverMutex.RLock()
	for server, count := range mc.serverQueryCount {
		if count > 0 {
			avgTime := float64(mc.serverResponseTime[server]) / float64(count)
			if snapshot, ok := resolverIndex[server]; ok {
				snapshot.avgObservedMs = avgTime
				snapshot.hasAvgObserved = true
				resolverIndex[server] = snapshot
			}
		}
	}
	mc.serverMutex.RUnlock()

	for i, snapshot := range resolverSnapshots {
		if updated, ok := resolverIndex[snapshot.name]; ok {
			resolverSnapshots[i] = updated
		}
	}

	// Get top domains (limited to 20) sorted by decreasing count
	topDomainsList := make([]map[string]any, 0)
	if mc.privacyLevel < 2 {
		// Create a slice of domain-count pairs
		type domainCount struct {
			domain string
			count  uint64
		}
		// Read domain data with its own lock
		mc.domainMutex.RLock()
		domainCounts := make([]domainCount, 0, len(mc.topDomains))
		for domain, hits := range mc.topDomains {
			domainCounts = append(domainCounts, domainCount{domain, hits})
		}
		mc.domainMutex.RUnlock()

		// Sort by decreasing count
		sort.Slice(domainCounts, func(i, j int) bool {
			if domainCounts[i].count != domainCounts[j].count {
				return domainCounts[i].count > domainCounts[j].count
			}
			return domainCounts[i].domain < domainCounts[j].domain
		})

		// Take top 20
		count := 0
		for _, dc := range domainCounts {
			topDomainsList = append(topDomainsList, map[string]any{
				"domain": dc.domain,
				"count":  dc.count,
			})
			count++
			if count >= 20 {
				break
			}
		}
	}

	// Get query type distribution sorted by decreasing count and limited to 10
	queryTypesList := make([]map[string]any, 0)

	// Create a slice of query type-count pairs
	type queryTypeCount struct {
		qtype string
		count uint64
	}
	// Read query types with its own lock
	mc.queryTypesMutex.RLock()
	queryTypeCounts := make([]queryTypeCount, 0, len(mc.queryTypes))
	for qtype, count := range mc.queryTypes {
		queryTypeCounts = append(queryTypeCounts, queryTypeCount{qtype, count})
	}
	mc.queryTypesMutex.RUnlock()

	// Sort by decreasing count
	sort.Slice(queryTypeCounts, func(i, j int) bool {
		if queryTypeCounts[i].count != queryTypeCounts[j].count {
			return queryTypeCounts[i].count > queryTypeCounts[j].count
		}
		return queryTypeCounts[i].qtype < queryTypeCounts[j].qtype
	})

	// Take top 10
	count := 0
	for _, qtc := range queryTypeCounts {
		queryTypesList = append(queryTypesList, map[string]any{
			"type":  qtc.qtype,
			"count": qtc.count,
		})
		count++
		if count >= 10 {
			break
		}
	}

	// Read recent queries with its own lock
	mc.queryLogMutex.RLock()
	recentQueries := make([]QueryLogEntry, mc.recentCount)
	ringCap := len(mc.recentQueries)
	for i := 0; i < mc.recentCount; i++ {
		recentQueries[i] = mc.recentQueries[(mc.recentHead+i)%ringCap]
	}
	mc.queryLogMutex.RUnlock()

	resolverHealth := make([]map[string]any, 0, len(resolverSnapshots))
	for _, snapshot := range resolverSnapshots {
		entry := map[string]any{
			"name":           snapshot.name,
			"proto":          snapshot.proto,
			"status":         snapshot.status,
			"success_rate":   snapshot.success,
			"total_queries":  snapshot.total,
			"failed_queries": snapshot.failed,
			"score":          snapshot.score,
		}
		if snapshot.hasAvgObserved {
			entry["avg_response_ms"] = snapshot.avgObservedMs
		}
		if snapshot.ageSeconds >= 0 {
			entry["age_seconds"] = snapshot.ageSeconds
		}
		if !snapshot.lastUpdate.IsZero() {
			entry["last_update"] = snapshot.lastUpdate
		}
		if !snapshot.lastAction.IsZero() {
			entry["last_action"] = snapshot.lastAction
		}
		resolverHealth = append(resolverHealth, entry)
	}

	sourceRefresh := mc.collectSourceRefresh()
	generatedAt := time.Now().UTC()

	// Return all metrics and cache the result
	metrics := map[string]any{
		"total_queries":      totalQueries,
		"queries_per_second": queriesPerSecond,
		"uptime_seconds":     time.Since(startTime).Seconds(),
		"cache_hit_ratio":    cacheHitRatio,
		"cache_hits":         cacheHits,
		"cache_misses":       cacheMisses,
		"avg_response_time":  avgResponseTime,
		"blocked_queries":    blockCount,
		"top_domains":        topDomainsList,
		"query_types":        queryTypesList,
		"recent_queries":     recentQueries,
		"cache_stats":        cacheStats,
		"resolver_health":    resolverHealth,
		"sources":            sourceRefresh,
		"generated_at":       generatedAt,
	}

	// Only cache it if no update finished in the meantime.
	mc.cacheMutex.Lock()
	if mc.cacheGeneration == gen {
		mc.cachedMetrics = metrics
		mc.cacheLastUpdate = generatedAt
	}
	mc.cacheMutex.Unlock()

	return metrics
}

// requestScheme - Returns the scheme the client used, which a TLS-terminating
// proxy reports in X-Forwarded-Proto. Browsers cannot forge that header on a
// WebSocket handshake. Some proxies report these handshakes as ws or wss.
func requestScheme(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-Proto")
	if comma := strings.IndexByte(forwarded, ','); comma >= 0 {
		forwarded = forwarded[:comma]
	}
	switch strings.ToLower(strings.TrimSpace(forwarded)) {
	case "http", "ws":
		return "http"
	case "https", "wss":
		return "https"
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// setDynamicCacheHeaders - Sets cache headers for dynamic content (metrics, API)
func setDynamicCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
}

// setStaticCacheHeaders - Sets cache headers for static content
func setStaticCacheHeaders(w http.ResponseWriter, maxAge int) {
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAge))
	w.Header().Set("Expires", time.Now().Add(time.Duration(maxAge)*time.Second).Format(http.TimeFormat))
}

// handleRoot - Handles the root path
func (ui *MonitoringUI) handleRoot(w http.ResponseWriter, r *http.Request) {
	// Handle preflight OPTIONS request
	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	// Don't cache: ensures the browser revalidates auth before the JS issues /api/metrics and WebSocket calls.
	setDynamicCacheHeaders(w)
	w.Header().Set("Content-Type", "text/html")
	body := strings.ReplaceAll(MainHTMLTemplate, "{{VERSION}}", AppVersion)
	w.Write([]byte(body))
}

// handleMetrics - Handles the metrics API endpoint
func (ui *MonitoringUI) handleMetrics(w http.ResponseWriter, r *http.Request) {
	dlog.Debugf("Received metrics request from %s", r.RemoteAddr)

	// Set dynamic cache headers for API
	setDynamicCacheHeaders(w)

	// Handle preflight OPTIONS request
	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return
	}

	metrics := ui.metricsCollector.GetMetrics()

	w.Header().Set("Content-Type", "application/json")

	// Marshal the data to JSON
	jsonData, err := json.Marshal(metrics)
	if err != nil {
		dlog.Errorf("Error marshaling metrics: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Write(jsonData)
}

const (
	wsReadLimit      = 4096
	wsPongWait       = 120 * time.Second
	wsPingPeriod     = 50 * time.Second
	wsWriteWait      = 5 * time.Second
	wsIdleTickPeriod = 2 * time.Second
)

func (ui *MonitoringUI) removeClient(client *wsClient) {
	ui.clientsMutex.Lock()
	delete(ui.clients, client)
	ui.clientsMutex.Unlock()
	client.close()
}

func (ui *MonitoringUI) wsWriteLoop(client *wsClient) {
	pingTicker := time.NewTicker(wsPingPeriod)
	defer func() {
		pingTicker.Stop()
		ui.removeClient(client)
	}()

	for {
		select {
		case <-client.done:
			return
		case pm := <-client.send:
			_ = client.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := client.conn.WritePreparedMessage(pm); err != nil {
				dlog.Debugf("WebSocket write error: %v", err)
				return
			}
		case <-client.pongCh:
			_ = client.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := client.conn.WriteJSON(map[string]string{"type": "pong"}); err != nil {
				dlog.Warnf("Error sending pong: %v", err)
				return
			}
		case <-pingTicker.C:
			if err := client.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsWriteWait)); err != nil {
				dlog.Debugf("WebSocket ping error: %v", err)
				return
			}
		}
	}
}

// handleWebSocket - Handles WebSocket connections
func (ui *MonitoringUI) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// Handle preflight OPTIONS request
	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return
	}

	conn, err := ui.upgrader.Upgrade(w, r, nil)
	if err != nil {
		dlog.Warnf("WebSocket upgrade error: %v", err)
		return
	}

	client := &wsClient{
		conn:   conn,
		send:   make(chan *websocket.PreparedMessage, 1),
		pongCh: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}

	// Queue it before registering, so that broadcasts can only replace it with newer data.
	if pm, err := ui.metricsMessage(); err == nil {
		client.enqueue(pm)
	}

	ui.clientsMutex.Lock()
	if ui.stopped {
		ui.clientsMutex.Unlock()
		client.close()
		return
	}
	ui.clients[client] = struct{}{}
	ui.clientsMutex.Unlock()

	go ui.wsWriteLoop(client)

	// Handle client messages and disconnection
	go func() {
		defer func() {
			ui.removeClient(client)
			dlog.Debugf("WebSocket connection closed and cleaned up")
		}()

		conn.SetReadLimit(wsReadLimit)
		// Set up ping/pong handlers for keep-alive (using WebSocket protocol level)
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		conn.SetPongHandler(func(string) error {
			dlog.Debugf("Received pong from client")
			_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
			return nil
		})

		for {
			// Read message from client
			var msg map[string]any
			err := conn.ReadJSON(&msg)
			if err != nil {
				if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
					dlog.Warnf("WebSocket unexpected close error: %v", err)
				}
				break
			}
			_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))

			// Handle ping message from client (application level)
			if msgType, ok := msg["type"].(string); ok && msgType == "ping" {
				dlog.Debugf("Received ping message from client")
				select {
				case client.pongCh <- struct{}{}:
				default:
				}
			}
		}
	}()
}

// handleStatic - Handles static files
func (ui *MonitoringUI) handleStatic(w http.ResponseWriter, r *http.Request) {
	// This is a placeholder for serving static files
	// In this implementation, we're embedding everything in the HTML
	http.NotFound(w, r)
}

// handleStaticJS - Serves the JavaScript for the monitoring UI
func (ui *MonitoringUI) handleStaticJS(w http.ResponseWriter, r *http.Request) {
	// JavaScript is static - cache for 1 hour
	setStaticCacheHeaders(w, 3600)
	w.Header().Set("Content-Type", "application/javascript")
	w.Write([]byte(MonitoringJSContent))
}

// handlePrometheus - Serves Prometheus metrics
func (ui *MonitoringUI) handlePrometheus(w http.ResponseWriter, r *http.Request) {
	dlog.Debugf("Received Prometheus metrics request from %s", r.RemoteAddr)

	if !ui.metricsCollector.prometheusEnabled {
		http.NotFound(w, r)
		return
	}

	// Generate Prometheus metrics
	metrics := ui.metricsCollector.generatePrometheusMetrics()

	// Set appropriate headers for Prometheus
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	setDynamicCacheHeaders(w) // Always fresh for metrics

	// Write metrics
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(metrics))
}

// basicAuthMiddleware - Adds basic authentication to the HTTP server
func (ui *MonitoringUI) basicAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip auth if username is empty
		if ui.config.Username == "" {
			next.ServeHTTP(w, r)
			return
		}

		user, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(user), []byte(ui.config.Username)) != 1 ||
			subtle.ConstantTimeCompare([]byte(pass), []byte(ui.config.Password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="DNSCrypt Proxy Monitoring"`)
			w.WriteHeader(401)
			w.Write([]byte("Unauthorized"))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (ui *MonitoringUI) scheduleBroadcast() {
	select {
	case ui.broadcastCh <- struct{}{}:
	default:
	}
}

func (ui *MonitoringUI) broadcastLoop() {
	idleTicker := time.NewTicker(wsIdleTickPeriod)
	defer idleTicker.Stop()

	var lastBroadcast time.Time
	for {
		select {
		case <-ui.stopCh:
			return
		case <-ui.broadcastCh:
			if wait := ui.broadcastMinDelay - time.Since(lastBroadcast); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ui.stopCh:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			// This update covers the requests that came in while we waited.
			select {
			case <-ui.broadcastCh:
			default:
			}
			ui.broadcastMetrics()
			lastBroadcast = time.Now()
		case <-idleTicker.C:
			if time.Since(lastBroadcast) >= wsIdleTickPeriod {
				ui.broadcastMetrics()
				lastBroadcast = time.Now()
			}
		}
	}
}

// broadcastMetrics - Broadcasts metrics to all connected WebSocket clients
func (ui *MonitoringUI) broadcastMetrics() {
	ui.clientsMutex.Lock()
	if len(ui.clients) == 0 {
		ui.clientsMutex.Unlock()
		return
	}
	clients := slices.Collect(maps.Keys(ui.clients))
	ui.clientsMutex.Unlock()

	pm, err := ui.metricsMessage()
	if err != nil {
		dlog.Debugf("Unable to prepare the metrics for broadcast: %v", err)
		return
	}
	for _, client := range clients {
		client.enqueue(pm)
	}
}

func (ui *MonitoringUI) metricsMessage() (*websocket.PreparedMessage, error) {
	jsonData, err := json.Marshal(ui.metricsCollector.GetMetrics())
	if err != nil {
		return nil, err
	}
	return websocket.NewPreparedMessage(websocket.TextMessage, jsonData)
}
