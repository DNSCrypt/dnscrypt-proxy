package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"github.com/jedisct1/dlog"
)

type CloakedName struct {
	target      string
	ipv4        []net.IP
	ipv6        []net.IP
	lastUpdate4 *time.Time
	lastUpdate6 *time.Time
	ttl4        uint32
	ttl6        uint32
	lineNo      int
	isIP        bool
	PTR         []string
}

// followsTarget returns true when resolving this rule requires following its
// name target. Rules mapped to at least one IP address never follow it.
func (cloakedName *CloakedName) followsTarget() bool {
	return !cloakedName.isIP && cloakedName.target != ""
}

type PluginCloak struct {
	sync.RWMutex
	patternMatcher *PatternMatcher
	ttl            uint32
	createPTR      bool

	// Hot-reloading support
	configFile     string
	configWatcher  *ConfigWatcher
	stagingMatcher *PatternMatcher
}

func (plugin *PluginCloak) Name() string {
	return "cloak"
}

func (plugin *PluginCloak) Description() string {
	return "Return a synthetic IP address or a flattened CNAME for specific names"
}

func (plugin *PluginCloak) Init(proxy *Proxy) error {
	plugin.configFile = proxy.cloakFile
	dlog.Noticef("Loading the set of cloaking rules from [%s]", plugin.configFile)

	lines, err := ReadTextFile(plugin.configFile)
	if err != nil {
		return err
	}

	plugin.ttl = proxy.cloakTTL
	plugin.createPTR = proxy.cloakedPTR
	plugin.patternMatcher = NewPatternMatcher()

	if err := plugin.loadRules(lines, plugin.patternMatcher); err != nil {
		return err
	}

	return nil
}

// loadRules parses cloaking rules from text and adds them to a pattern matcher
func (plugin *PluginCloak) loadRules(lines string, patternMatcher *PatternMatcher) error {
	cloakedNames := make(map[string]*CloakedName)

	for lineNo, line := range strings.Split(lines, "\n") {
		line = TrimAndStripInlineComments(line)
		if len(line) == 0 {
			continue
		}

		var target string
		parts := strings.FieldsFunc(line, unicode.IsSpace)
		if len(parts) == 2 {
			line = strings.TrimSpace(parts[0])
			target = strings.TrimSpace(parts[1])
		} else if len(parts) > 2 {
			dlog.Errorf("Syntax error in cloaking rules at line %d -- Unexpected space character", 1+lineNo)
			continue
		}
		if len(line) == 0 || len(target) == 0 {
			dlog.Errorf("Syntax error in cloaking rules at line %d -- Missing name or target", 1+lineNo)
			continue
		}

		line = strings.ToLower(line)
		cloakedName, found := cloakedNames[line]
		if !found {
			cloakedName = &CloakedName{}
		}

		ip := net.ParseIP(target)
		if ip != nil {
			if ipv4 := ip.To4(); ipv4 != nil {
				cloakedName.ipv4 = append(cloakedName.ipv4, ipv4)
			} else {
				cloakedName.ipv6 = append(cloakedName.ipv6, ip)
			}
			cloakedName.isIP = true
		} else {
			if normalizedTarget, err := NormalizeQName(target); err == nil {
				cloakedName.target = normalizedTarget
			} else {
				cloakedName.target = strings.TrimSuffix(strings.ToLower(target), ".")
			}
		}
		cloakedName.lineNo = lineNo + 1
		cloakedNames[line] = cloakedName

		if !plugin.createPTR || ip == nil || strings.Contains(line, "*") || isGlobCandidate(line) {
			continue
		}
		ptrFQDN := ptrNameToFQDN(line)
		if len(ptrFQDN) == 0 {
			continue
		}

		var ptrLine string
		if ipv4 := ip.To4(); ipv4 != nil {
			reversed, err := reverseAddr(ipv4.String())
			if err != nil {
				dlog.Errorf("Failed to reverse IPv4 address at line %d: %v", lineNo+1, err)
				continue
			}
			ptrLine = strings.TrimSuffix(reversed, ".")
		} else {
			reversed, err := reverseAddr(ip.String())
			if err != nil {
				dlog.Errorf("Failed to reverse IPv6 address at line %d: %v", lineNo+1, err)
				continue
			}
			ptrLine = strings.TrimSuffix(reversed, ".")
		}
		ptrQueryLine := ptrEntryToQuery(ptrLine)
		ptrCloakedName, found := cloakedNames[ptrQueryLine]
		if !found {
			ptrCloakedName = &CloakedName{}
		}
		ptrCloakedName.isIP = true
		ptrCloakedName.PTR = append((*ptrCloakedName).PTR, ptrFQDN)
		ptrCloakedName.lineNo = lineNo + 1
		cloakedNames[ptrQueryLine] = ptrCloakedName
	}

	for line, cloakedName := range cloakedNames {
		if err := patternMatcher.Add(line, cloakedName, cloakedName.lineNo); err != nil {
			dlog.Error(err)
			delete(cloakedNames, line)
			continue
		}
	}

	return detectCloakingLoops(cloakedNames, patternMatcher)
}

// detectCloakingLoops rejects rules whose name targets form a resolution loop.
// A target that matches another cloaking rule is fine as long as the chain
// terminates: rules mapped to IP addresses never follow their name target at
// runtime, so they end the chain. Only chains that revisit a rule can loop
// forever. The offender with the lowest line number is reported so the error
// does not depend on map iteration order.
func detectCloakingLoops(cloakedNames map[string]*CloakedName, patternMatcher *PatternMatcher) error {
	var firstRecursive *CloakedName
	var firstRecursivePattern string
	for _, cloakedName := range cloakedNames {
		if !cloakedName.followsTarget() {
			continue
		}
		visited := map[*CloakedName]bool{cloakedName: true}
		current := cloakedName
		for {
			matched, pattern, xNext := patternMatcher.Eval(current.target)
			if !matched {
				break
			}
			next := xNext.(*CloakedName)
			if !next.followsTarget() {
				break
			}
			if visited[next] {
				if firstRecursive == nil || cloakedName.lineNo < firstRecursive.lineNo {
					firstRecursive = cloakedName
					firstRecursivePattern = pattern
				}
				break
			}
			visited[next] = true
			current = next
		}
	}
	if firstRecursive != nil {
		return fmt.Errorf(
			"recursive cloaking rule at line %d: target [%s] loops back to cloak pattern [%s]",
			firstRecursive.lineNo, firstRecursive.target, firstRecursivePattern,
		)
	}
	return nil
}

func ptrEntryToQuery(ptrEntry string) string {
	return "=" + ptrEntry
}

func ptrNameToFQDN(ptrLine string) string {
	ptrLine = strings.TrimPrefix(ptrLine, "=")
	ptrLine = strings.TrimPrefix(ptrLine, ".")
	return fqdn(ptrLine)
}

func (plugin *PluginCloak) Drop() error {
	if plugin.configWatcher != nil {
		plugin.configWatcher.RemoveFile(plugin.configFile)
	}
	return nil
}

// PrepareReload loads new cloaking rules into staging matcher but doesn't apply them yet
func (plugin *PluginCloak) PrepareReload() error {
	// Read the configuration file
	lines, err := SafeReadTextFile(plugin.configFile)
	if err != nil {
		return fmt.Errorf("error reading config file during reload preparation: %w", err)
	}

	stagingMatcher := NewPatternMatcher()

	// Load rules into staging matcher
	if err := plugin.loadRules(lines, stagingMatcher); err != nil {
		return fmt.Errorf("error parsing config during reload preparation: %w", err)
	}

	plugin.Lock()
	plugin.stagingMatcher = stagingMatcher
	plugin.Unlock()

	return nil
}

// ApplyReload atomically replaces the active pattern matcher with the staging one
func (plugin *PluginCloak) ApplyReload() error {
	plugin.Lock()
	defer plugin.Unlock()

	if plugin.stagingMatcher == nil {
		return errors.New("no staged configuration to apply")
	}

	plugin.patternMatcher = plugin.stagingMatcher
	plugin.stagingMatcher = nil

	dlog.Noticef("Applied new configuration for plugin [%s]", plugin.Name())
	return nil
}

// CancelReload cleans up any staging resources
func (plugin *PluginCloak) CancelReload() {
	plugin.Lock()
	plugin.stagingMatcher = nil
	plugin.Unlock()
}

// Reload implements hot-reloading for the plugin
func (plugin *PluginCloak) Reload() error {
	return StandardReloadPattern(plugin.Name(), func() error {
		if err := plugin.PrepareReload(); err != nil {
			plugin.CancelReload()
			return err
		}
		return plugin.ApplyReload()
	})
}

// GetConfigPath returns the path to the plugin's configuration file
func (plugin *PluginCloak) GetConfigPath() string {
	return plugin.configFile
}

// SetConfigWatcher sets the config watcher for this plugin
func (plugin *PluginCloak) SetConfigWatcher(watcher *ConfigWatcher) {
	plugin.configWatcher = watcher
}

func (plugin *PluginCloak) Eval(pluginsState *PluginsState, msg *dns.Msg) error {
	question := msg.Question[0]
	qtype := dns.RRToType(question)
	qname := question.Header().Name
	if question.Header().Class != dns.ClassINET || qtype == dns.TypeNS || qtype == dns.TypeSOA {
		return nil
	}
	now := time.Now()

	// Use read lock for thread-safe access to patternMatcher
	plugin.RLock()
	_, _, xcloakedName := plugin.patternMatcher.Eval(pluginsState.qName)
	if xcloakedName == nil {
		plugin.RUnlock()
		return nil
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypePTR {
		plugin.RUnlock()
		pluginsState.action = PluginsActionReject
		pluginsState.returnCode = PluginsReturnCodeCloak
		return nil
	}
	cloakedName := xcloakedName.(*CloakedName)
	// Follow aliases to other cloaked names. Loops were rejected when loading the rules.
	for cloakedName.followsTarget() {
		matched, _, next := plugin.patternMatcher.Eval(cloakedName.target)
		if !matched {
			break
		}
		cloakedName = next.(*CloakedName)
	}
	ttl, expired := plugin.ttl, false
	var lastUpdate *time.Time
	switch qtype {
	case dns.TypeA:
		lastUpdate = cloakedName.lastUpdate4
		if cloakedName.ttl4 > 0 && cloakedName.ttl4 < ttl {
			ttl = cloakedName.ttl4
		}
	case dns.TypeAAAA:
		lastUpdate = cloakedName.lastUpdate6
		if cloakedName.ttl6 > 0 && cloakedName.ttl6 < ttl {
			ttl = cloakedName.ttl6
		}
	}
	if lastUpdate != nil {
		if elapsed := uint32(now.Sub(*lastUpdate).Seconds()); elapsed < ttl {
			ttl -= elapsed
		} else {
			expired = true
		}
	}
	synth := EmptyResponseFromMessage(msg)
	if cloakedName.followsTarget() &&
		((qtype == dns.TypeA && cloakedName.ipv4 == nil) || (qtype == dns.TypeAAAA && cloakedName.ipv6 == nil) || expired) {
		target := cloakedName.target
		plugin.RUnlock()
		foundIPs, negTTL, hasNegTTL, err := resolveCloakTarget(pluginsState.xTransport, target, qtype)
		if err != nil {
			synth.Rcode = dns.RcodeServerFailure
			pluginsState.synthResponse = synth
			pluginsState.action = PluginsActionSynth
			pluginsState.returnCode = PluginsReturnCodeCloak
			return nil
		}

		// A negative answer with a zero TTL isn't cached, but still clears the expired addresses.
		var updatedAt *time.Time
		var cacheTTL uint32
		var cachedIPs []net.IP
		if len(foundIPs) > 0 || !hasNegTTL || negTTL > 0 {
			updatedAt = &now
			cacheTTL = plugin.ttl
			if len(foundIPs) == 0 && hasNegTTL {
				cacheTTL = min(cacheTTL, negTTL)
			}
			cachedIPs = slices.Clone(foundIPs[:min(16, len(foundIPs))])
		}
		plugin.Lock()
		switch qtype {
		case dns.TypeA:
			cloakedName.lastUpdate4, cloakedName.ttl4, cloakedName.ipv4 = updatedAt, cacheTTL, cachedIPs
		case dns.TypeAAAA:
			cloakedName.lastUpdate6, cloakedName.ttl6, cloakedName.ipv6 = updatedAt, cacheTTL, cachedIPs
		}
		plugin.Unlock()
		plugin.RLock()
		ttl = cacheTTL
	}
	synth.Answer = []dns.RR{}
	if qtype == dns.TypeA {
		for _, ip := range cloakedName.ipv4 {
			rr := new(dns.A)
			rr.Hdr = dns.Header{Name: qname, Class: dns.ClassINET, TTL: ttl}
			rr.A = rdata.A{Addr: netip.AddrFrom4([4]byte(ip.To4()))}
			synth.Answer = append(synth.Answer, rr)
		}
	} else if qtype == dns.TypeAAAA {
		for _, ip := range cloakedName.ipv6 {
			rr := new(dns.AAAA)
			rr.Hdr = dns.Header{Name: qname, Class: dns.ClassINET, TTL: ttl}
			rr.AAAA = rdata.AAAA{Addr: netip.AddrFrom16([16]byte(ip.To16()))}
			synth.Answer = append(synth.Answer, rr)
		}
	} else if qtype == dns.TypePTR {
		for _, ptr := range cloakedName.PTR {
			rr := new(dns.PTR)
			rr.Hdr = dns.Header{Name: qname, Class: dns.ClassINET, TTL: ttl}
			rr.Ptr = ptr
			synth.Answer = append(synth.Answer, rr)
		}
	}
	plugin.RUnlock()

	rand.Shuffle(
		len(synth.Answer),
		func(i, j int) { synth.Answer[i], synth.Answer[j] = synth.Answer[j], synth.Answer[i] },
	)
	pluginsState.synthResponse = synth
	pluginsState.action = PluginsActionSynth
	pluginsState.returnCode = PluginsReturnCodeCloak
	return nil
}

// resolveCloakTarget resolves a cloaking target through our own listeners.
// An empty answer is only trusted with an SOA or from a recursive server, so referrals and broken CNAME chains don't get cached as empty.
func resolveCloakTarget(xTransport *XTransport, target string, qtype uint16) ([]net.IP, uint32, bool, error) {
	if xTransport == nil {
		return nil, 0, false, errors.New("Empty transport")
	}
	resolvers := xTransport.getInternalResolvers()
	if len(resolvers) == 0 {
		return nil, 0, false, errors.New("Empty resolvers")
	}
	protos := []string{"udp", "tcp"}
	if xTransport.mainProto == "tcp" {
		protos = []string{"tcp", "udp"}
	}
	transport := dns.NewTransport()
	transport.ReadTimeout = ResolverReadTimeout
	transport.WriteTimeout = ResolverReadTimeout
	transport.Dialer.Timeout = ResolverReadTimeout
	dnsClient := dns.Client{Transport: transport}
	var lastErr error
	for _, resolver := range resolvers {
		for _, proto := range protos {
			msg := dns.NewMsg(fqdn(target), qtype)
			msg.RecursionDesired = true
			msg.UDPSize = uint16(MaxDNSPacketSize)
			msg.Security = true
			ctx, cancel := context.WithTimeout(context.Background(), ResolverReadTimeout)
			in, _, err := dnsClient.Exchange(ctx, msg, proto, resolver)
			cancel()
			if err != nil {
				lastErr = err
				continue
			}
			if in == nil {
				lastErr = errors.New("empty DNS response")
				continue
			}
			if err := validateResponseForQuery(msg, in); err != nil {
				lastErr = err
				continue
			}
			if in.Truncated {
				lastErr = errors.New("truncated DNS response")
				continue
			}
			if in.Rcode != dns.RcodeSuccess {
				lastErr = fmt.Errorf("DNS resolution failed with rcode %d", in.Rcode)
				continue
			}
			var ips []net.IP
			for _, answer := range in.Answer {
				if dns.RRToType(answer) == qtype {
					switch qtype {
					case dns.TypeA:
						ips = append(ips, answer.(*dns.A).A.Addr.AsSlice())
					case dns.TypeAAAA:
						ips = append(ips, answer.(*dns.AAAA).AAAA.Addr.AsSlice())
					}
				}
			}
			if len(ips) > 0 {
				return ips, 0, false, nil
			}
			// Follow the CNAME chain to the name that has no records.
			terminalName := strings.TrimSuffix(strings.ToLower(target), ".")
			for range len(in.Answer) {
				advanced := false
				for _, answer := range in.Answer {
					if cname, ok := answer.(*dns.CNAME); ok {
						owner := strings.TrimSuffix(strings.ToLower(cname.Hdr.Name), ".")
						if owner == terminalName {
							next := strings.TrimSuffix(strings.ToLower(cname.Target), ".")
							if next != terminalName {
								terminalName = next
								advanced = true
								break
							}
						}
					}
				}
				if !advanced {
					break
				}
			}
			// The SOA has to be for that name or one of its parents (RFC 2308).
			var negTTL uint32
			hasSOA := false
			for _, ns := range in.Ns {
				if soa, ok := ns.(*dns.SOA); ok {
					soaOwner := strings.TrimSuffix(strings.ToLower(soa.Hdr.Name), ".")
					if soaOwner != "" && terminalName != soaOwner && !strings.HasSuffix(terminalName, "."+soaOwner) {
						continue
					}
					ttl := min(soa.Hdr.TTL, soa.Minttl)
					if !hasSOA || ttl < negTTL {
						negTTL = ttl
					}
					hasSOA = true
				}
			}
			if hasSOA {
				return []net.IP{}, negTTL, true, nil
			}
			if in.RecursionAvailable && len(in.Answer) == 0 && len(in.Ns) == 0 {
				return []net.IP{}, 0, false, nil
			}
			lastErr = errors.New("no IP addresses returned (incomplete or referral response)")
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no IP addresses returned")
	}
	return nil, 0, false, lastErr
}
