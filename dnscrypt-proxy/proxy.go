package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jedisct1/dlog"
	clocksmith "github.com/jedisct1/go-clocksmith"
	stamps "github.com/jedisct1/go-dnsstamps"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type Proxy struct {
	pluginsGlobals           PluginsGlobals
	serversInfo              ServersInfo
	questionSizeEstimator    QuestionSizeEstimator
	registeredServers        []RegisteredServer
	dns64Resolvers           []string
	dns64Prefixes            []string
	pref64                   []*net.IPNet
	serversBlockingFragments []string
	ednsClientSubnets        []*net.IPNet
	queryLogIgnoredQtypes    []string
	localDoHListeners        []*net.TCPListener
	queryMeta                []string
	enableHotReload          bool
	udpListeners             []*net.UDPConn
	sources                  []*Source
	tcpListeners             []*net.TCPListener
	registeredRelays         []RegisteredServer
	listenAddresses          []string
	localDoHListenAddresses  []string
	monitoringUI             MonitoringUIConfig
	monitoringInstance       *MonitoringUI
	monitoringMu             sync.Mutex
	monitoringStopped        bool
	xTransport               *XTransport
	allWeeklyRanges          *map[string]WeeklyRanges
	routes                   *map[string][]string
	captivePortalMap         *CaptivePortalMap
	nxLogFormat              string
	localDoHCertFile         string
	localDoHCertKeyFile      string
	captivePortalMapFile     string
	localDoHPath             string
	cloakFile                string
	forwardFile              string
	blockIPFormat            string
	blockIPLogFile           string
	allowedIPFile            string
	allowedIPFormat          string
	allowedIPLogFile         string
	queryLogFormat           string
	blockIPFile              string
	allowNameFile            string
	allowNameFormat          string
	allowNameLogFile         string
	blockNameLogFile         string
	blockNameFormat          string
	blockNameFile            string
	queryLogFile             string
	blockedQueryResponse     string
	userName                 string
	nxLogFile                string
	proxySecretKey           [32]byte
	proxyPublicKey           [32]byte
	// cryptoKeyMu guards proxySecretKey, proxyPublicKey, and the classic
	// SharedKey of every ServerInfo while the client key is rotated.
	cryptoKeyMu                   sync.RWMutex
	ServerNames                   []string
	DisabledServerNames           []string
	requiredProps                 stamps.ServerInformalProperties
	certRefreshDelayAfterFailure  time.Duration
	timeout                       time.Duration
	certRefreshDelay              time.Duration
	certRefreshConcurrency        int
	cacheSize                     int
	logMaxBackups                 int
	logMaxAge                     int
	logMaxSize                    int
	cacheNegMinTTL                uint32
	rejectTTL                     uint32
	cacheMaxTTL                   uint32
	clientsCount                  uint32
	maxClients                    uint32
	timeoutLoadReduction          float64
	cacheMinTTL                   uint32
	cacheNegMaxTTL                uint32
	cloakTTL                      uint32
	cloakedPTR                    bool
	cache                         bool
	pluginBlockIPv6               bool
	ephemeralKeys                 bool
	pluginBlockUnqualified        bool
	showCerts                     bool
	pqDNSCrypt                    bool
	certIgnoreTimestamp           bool
	forceTCP                      bool
	skipAnonIncompatibleResolvers bool
	anonDirectCertFallback        bool
	pluginBlockUndelegated        bool
	child                         bool
	SourceIPv4                    bool
	SourceIPv6                    bool
	SourceDNSCrypt                bool
	SourceDoH                     bool
	SourceODoH                    bool
	listenersMu                   sync.Mutex
	ipCryptConfig                 *IPCryptConfig
	udpConnPool                   *UDPConnPool
	netMonitor                    *networkMonitor
}

func (proxy *Proxy) registerUDPListener(conn *net.UDPConn) {
	if conn.LocalAddr().(*net.UDPAddr).IP.IsUnspecified() {
		ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst, true)
		ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true)
	}
	proxy.listenersMu.Lock()
	proxy.udpListeners = append(proxy.udpListeners, conn)
	proxy.listenersMu.Unlock()
}

func (proxy *Proxy) registerTCPListener(listener *net.TCPListener) {
	proxy.listenersMu.Lock()
	proxy.tcpListeners = append(proxy.tcpListeners, listener)
	proxy.listenersMu.Unlock()
}

func (proxy *Proxy) registerLocalDoHListener(listener *net.TCPListener) {
	proxy.listenersMu.Lock()
	proxy.localDoHListeners = append(proxy.localDoHListeners, listener)
	proxy.listenersMu.Unlock()
}

func (proxy *Proxy) handleNetworkChange() {
	if proxy.ephemeralKeys {
		return
	}
	if err := proxy.rotateDNSCryptClientKey(); err != nil {
		dlog.Errorf("Unable to rotate DNSCrypt client key after network change: %v", err)
		return
	}
	dlog.Notice("Rotated DNSCrypt client key after network change")
}

func (proxy *Proxy) addDNSListener(listenAddrStr string) {
	udp := "udp"
	tcp := "tcp"
	isIPv4 := len(listenAddrStr) > 0 && isDigit(listenAddrStr[0])
	if isIPv4 {
		udp = "udp4"
		tcp = "tcp4"
	}
	listenUDPAddr, err := net.ResolveUDPAddr(udp, listenAddrStr)
	if err != nil {
		dlog.Fatal(err)
	}
	listenTCPAddr, err := net.ResolveTCPAddr(tcp, listenAddrStr)
	if err != nil {
		dlog.Fatal(err)
	}

	// if 'userName' is not set, continue as before
	if len(proxy.userName) <= 0 {
		if err := proxy.udpListenerFromAddr(listenUDPAddr); err != nil {
			dlog.Fatal(err)
		}
		if err := proxy.tcpListenerFromAddr(listenTCPAddr); err != nil {
			dlog.Fatal(err)
		}
		return
	}

	// if 'userName' is set and we are the parent process
	if !proxy.child {
		// parent
		listenerUDP, err := net.ListenUDP(udp, listenUDPAddr)
		if err != nil {
			dlog.Fatal(err)
		}
		listenerTCP, err := net.ListenTCP(tcp, listenTCPAddr)
		if err != nil {
			dlog.Fatal(err)
		}

		fdUDP, err := listenerUDP.File() // On Windows, the File method of UDPConn is not implemented.
		if err != nil {
			dlog.Fatalf("Unable to switch to a different user: %v", err)
		}
		fdTCP, err := listenerTCP.File() // On Windows, the File method of TCPListener is not implemented.
		if err != nil {
			dlog.Fatalf("Unable to switch to a different user: %v", err)
		}
		defer listenerUDP.Close()
		defer listenerTCP.Close()
		FileDescriptorsMu.Lock()
		FileDescriptors = append(FileDescriptors, fdUDP)
		FileDescriptors = append(FileDescriptors, fdTCP)
		FileDescriptorsMu.Unlock()
		return
	}

	// child
	FileDescriptorsMu.Lock()
	listenerUDP, err := net.FilePacketConn(os.NewFile(InheritedDescriptorsBase+FileDescriptorNum, "listenerUDP"))
	if err != nil {
		FileDescriptorsMu.Unlock()
		dlog.Fatalf("Unable to switch to a different user: %v", err)
	}
	FileDescriptorNum++

	listenerTCP, err := net.FileListener(os.NewFile(InheritedDescriptorsBase+FileDescriptorNum, "listenerTCP"))
	if err != nil {
		FileDescriptorsMu.Unlock()
		dlog.Fatalf("Unable to switch to a different user: %v", err)
	}
	FileDescriptorNum++
	FileDescriptorsMu.Unlock()

	dlog.Noticef("Now listening to %v [UDP]", listenUDPAddr)
	proxy.registerUDPListener(listenerUDP.(*net.UDPConn))

	dlog.Noticef("Now listening to %v [TCP]", listenAddrStr)
	proxy.registerTCPListener(listenerTCP.(*net.TCPListener))
}

func (proxy *Proxy) addLocalDoHListener(listenAddrStr string) {
	network := "tcp"
	isIPv4 := len(listenAddrStr) > 0 && isDigit(listenAddrStr[0])
	if isIPv4 {
		network = "tcp4"
	}
	listenTCPAddr, err := net.ResolveTCPAddr(network, listenAddrStr)
	if err != nil {
		dlog.Fatal(err)
	}

	// if 'userName' is not set, continue as before
	if len(proxy.userName) <= 0 {
		if err := proxy.localDoHListenerFromAddr(listenTCPAddr); err != nil {
			dlog.Fatal(err)
		}
		return
	}

	// if 'userName' is set and we are the parent process
	if !proxy.child {
		// parent
		listenerTCP, err := net.ListenTCP(network, listenTCPAddr)
		if err != nil {
			dlog.Fatal(err)
		}
		fdTCP, err := listenerTCP.File() // On Windows, the File method of TCPListener is not implemented.
		if err != nil {
			dlog.Fatalf("Unable to switch to a different user: %v", err)
		}
		defer listenerTCP.Close()
		FileDescriptorsMu.Lock()
		FileDescriptors = append(FileDescriptors, fdTCP)
		FileDescriptorsMu.Unlock()
		return
	}

	// child

	listenerTCP, err := net.FileListener(os.NewFile(InheritedDescriptorsBase+FileDescriptorNum, "listenerTCP"))
	if err != nil {
		dlog.Fatalf("Unable to switch to a different user: %v", err)
	}
	FileDescriptorNum++

	proxy.registerLocalDoHListener(listenerTCP.(*net.TCPListener))
	dlog.Noticef("Now listening to https://%v%v [DoH]", listenAddrStr, proxy.localDoHPath)
}

func (proxy *Proxy) StartProxy() {
	proxy.questionSizeEstimator = NewQuestionSizeEstimator()
	proxy.netMonitor = newNetworkMonitor()
	proxy.netMonitor.init()
	proxy.netMonitor.onChange = proxy.handleNetworkChange
	if err := proxy.initDNSCryptClientKey(); err != nil {
		dlog.Fatal(err)
	}
	go proxy.netMonitor.start(context.Background(), defaultNetworkMonitorInterval)

	// Initialize and start the monitoring UI if enabled
	if proxy.monitoringUI.Enabled {
		proxy.monitoringMu.Lock()
		if !proxy.monitoringStopped {
			dlog.Noticef("Initializing monitoring UI")
			ui := NewMonitoringUI(proxy)
			if ui == nil {
				dlog.Errorf("Failed to create monitoring UI instance")
			} else {
				dlog.Noticef("Starting monitoring UI")
				if err := ui.Start(); err != nil {
					dlog.Errorf("Failed to start monitoring UI: %v", err)
				} else {
					proxy.monitoringInstance = ui
					dlog.Noticef("Monitoring UI started successfully")
				}
			}
		}
		proxy.monitoringMu.Unlock()
	}

	proxy.xTransport.internalResolverReady.Store(false)
	proxy.xTransport.setInternalResolvers(proxy.listenAddresses)
	proxy.startAcceptingClients()
	if !proxy.showCerts {
		// Notify the service manager that dnscrypt-proxy is ready. dnscrypt-proxy manages itself in case
		// servers are not immediately live/reachable. The service manager may assume it is initialized and
		// functioning properly. Note that the service manager 'Ready' signal is delayed if netprobe
		// cannot reach the internet during start-up.
		if err := ServiceManagerReadyNotify(); err != nil {
			dlog.Fatal(err)
		}
	}
	liveServers, err := proxy.serversInfo.refresh(proxy)
	if liveServers > 0 {
		proxy.certIgnoreTimestamp = false
	}
	if proxy.showCerts {
		os.Exit(0)
	}
	if liveServers <= 0 {
		dlog.Error(err)
		dlog.Notice("dnscrypt-proxy is waiting for at least one server to be reachable")
	}
	proxy.serversInfo.RLock()
	hasRegisteredServers := len(proxy.serversInfo.registeredServers) > 0
	proxy.serversInfo.RUnlock()
	go func() {
		lastLogTime := time.Now()
		for {
			delay := PrefetchSources(proxy.xTransport, proxy.sources)
			proxy.updateRegisteredServers()
			clocksmith.Sleep(delay)

			// Log WP2 statistics every 5 minutes if debug logging is enabled
			if time.Since(lastLogTime) > 5*time.Minute {
				proxy.serversInfo.logWP2Stats()
				lastLogTime = time.Now()
			}

			runtime.GC()
		}
	}()
	if hasRegisteredServers {
		go func() {
			for {
				delay := proxy.certRefreshDelay
				if liveServers == 0 {
					delay = proxy.certRefreshDelayAfterFailure
				}
				clocksmith.Sleep(delay)
				liveServers, _ = proxy.serversInfo.refresh(proxy)
				if liveServers > 0 {
					proxy.certIgnoreTimestamp = false
				}
				runtime.GC()
			}
		}()
	}
}

func (proxy *Proxy) updateRegisteredServers() error {
	for _, source := range proxy.sources {
		registeredServers, err := source.Parse()
		if err != nil {
			if len(registeredServers) == 0 {
				dlog.Criticalf("Unable to use source [%s]: [%s]", source.name, err)
				return err
			}
			dlog.Warnf(
				"Error in source [%s]: [%s] -- Continuing with reduced server count [%d]",
				source.name,
				err,
				len(registeredServers),
			)
		}
		for _, registeredServer := range registeredServers {
			if registeredServer.stamp.Proto != stamps.StampProtoTypeDNSCryptRelay &&
				registeredServer.stamp.Proto != stamps.StampProtoTypeODoHRelay {
				if len(proxy.ServerNames) > 0 {
					if !includesName(proxy.ServerNames, registeredServer.name) {
						continue
					}
				} else if registeredServer.stamp.Props&proxy.requiredProps != proxy.requiredProps {
					continue
				}
			}
			if includesName(proxy.DisabledServerNames, registeredServer.name) {
				continue
			}
			if proxy.SourceIPv4 || proxy.SourceIPv6 {
				isIPv4, isIPv6 := true, false
				if registeredServer.stamp.Proto == stamps.StampProtoTypeDoH {
					isIPv4, isIPv6 = true, true
				}
				if strings.HasPrefix(registeredServer.stamp.ServerAddrStr, "[") {
					isIPv4, isIPv6 = false, true
				}
				if !(proxy.SourceIPv4 == isIPv4 || proxy.SourceIPv6 == isIPv6) {
					continue
				}
			}
			if registeredServer.stamp.Proto == stamps.StampProtoTypeDNSCryptRelay ||
				registeredServer.stamp.Proto == stamps.StampProtoTypeODoHRelay {
				var found bool
				for i, currentRegisteredRelay := range proxy.registeredRelays {
					if currentRegisteredRelay.name == registeredServer.name {
						found = true
						if currentRegisteredRelay.stamp.String() != registeredServer.stamp.String() {
							dlog.Infof(
								"Updating stamp for [%s] was: %s now: %s",
								registeredServer.name,
								currentRegisteredRelay.stamp.String(),
								registeredServer.stamp.String(),
							)
							proxy.registeredRelays[i].stamp = registeredServer.stamp
							dlog.Debugf("Total count of registered relays %v", len(proxy.registeredRelays))
						}
					}
				}
				if !found {
					dlog.Debugf("Adding [%s] to the set of available relays", registeredServer.name)
					proxy.registeredRelays = append(proxy.registeredRelays, registeredServer)
				}
			} else {
				if !((proxy.SourceDNSCrypt && registeredServer.stamp.Proto == stamps.StampProtoTypeDNSCrypt) ||
					(proxy.SourceDoH && registeredServer.stamp.Proto == stamps.StampProtoTypeDoH) ||
					(proxy.SourceODoH && registeredServer.stamp.Proto == stamps.StampProtoTypeODoHTarget)) {
					continue
				}
				var found bool
				for i, currentRegisteredServer := range proxy.registeredServers {
					if currentRegisteredServer.name == registeredServer.name {
						found = true
						if currentRegisteredServer.stamp.String() != registeredServer.stamp.String() {
							dlog.Infof("Updating stamp for [%s] was: %s now: %s", registeredServer.name, currentRegisteredServer.stamp.String(), registeredServer.stamp.String())
							proxy.registeredServers[i].stamp = registeredServer.stamp
						}
					}
				}
				if !found {
					dlog.Debugf("Adding [%s] to the set of wanted resolvers", registeredServer.name)
					proxy.registeredServers = append(proxy.registeredServers, registeredServer)
					dlog.Debugf("Total count of registered servers %v", len(proxy.registeredServers))
				}
			}
		}
	}
	for _, registeredServer := range proxy.registeredServers {
		proxy.serversInfo.registerServer(registeredServer.name, registeredServer.stamp)
	}
	for _, registeredRelay := range proxy.registeredRelays {
		proxy.serversInfo.registerRelay(registeredRelay.name, registeredRelay.stamp)
	}
	if proxy.xTransport.certHashes.Load() != nil {
		certHashes := make(map[string][][]byte)
		addHashes := func(stamp stamps.ServerStamp) {
			key := certHashesHostKey(stamp.ProviderName)
			certHashes[key] = append(certHashes[key], stamp.Hashes...)
		}
		for _, registeredServer := range proxy.registeredServers {
			if registeredServer.stamp.Proto == stamps.StampProtoTypeDoH {
				addHashes(registeredServer.stamp)
			}
		}
		for _, registeredRelay := range proxy.registeredRelays {
			if stamp := registeredRelay.stamp; stamp.Proto == stamps.StampProtoTypeODoHRelay && len(stamp.Hashes) > 0 {
				addHashes(stamp)
			}
		}
		if proxy.routes != nil {
			for _, via := range *proxy.routes {
				for _, relayName := range via {
					if stamp, err := stamps.NewServerStampFromString(relayName); err == nil &&
						stamp.Proto == stamps.StampProtoTypeODoHRelay && len(stamp.Hashes) > 0 {
						addHashes(stamp)
					}
				}
			}
		}
		proxy.xTransport.certHashes.Store(&certHashes)
	}
	return nil
}

// Sends replies from the address the client sent its query to
type udpReplyConn struct {
	*net.UDPConn
	oob []byte
}

func (conn *udpReplyConn) WriteTo(packet []byte, addr net.Addr) (int, error) {
	var dst net.IP
	if cm := new(ipv6.ControlMessage); cm.Parse(conn.oob) == nil && cm.Dst != nil {
		dst = cm.Dst
	} else if cm := new(ipv4.ControlMessage); cm.Parse(conn.oob) == nil {
		dst = cm.Dst
	}
	var source []byte
	if dst.To4() != nil {
		source = (&ipv4.ControlMessage{Src: dst}).Marshal()
	} else if dst != nil {
		source = (&ipv6.ControlMessage{Src: dst}).Marshal()
	}
	n, _, err := conn.WriteMsgUDP(packet, source, addr.(*net.UDPAddr))
	return n, err
}

func (proxy *Proxy) udpListener(clientPc *net.UDPConn) {
	defer clientPc.Close()
	oob := make([]byte, len(ipv4.NewControlMessage(ipv4.FlagDst))+len(ipv6.NewControlMessage(ipv6.FlagDst)))
	for {
		buffer := make([]byte, MaxDNSPacketSize-1)
		length, oobLength, _, udpAddr, err := clientPc.ReadMsgUDP(buffer, oob)
		if err != nil {
			if isUDPMessageTooLongError(err) {
				dlog.Debugf("Dropping oversized UDP packet: %v", err)
				continue
			}
			return
		}
		packet := buffer[:length]
		var clientAddr net.Addr = udpAddr
		var responsePc net.Conn = clientPc
		if oobLength > 0 {
			responsePc = &udpReplyConn{UDPConn: clientPc, oob: bytes.Clone(oob[:oobLength])}
		}
		if !proxy.clientsCountInc() {
			dlog.Warnf("Too many incoming connections (max=%d)", proxy.maxClients)
			dlog.Debugf("Number of goroutines: %d", runtime.NumGoroutine())
			proxy.processIncomingQuery(
				"udp",
				proxy.xTransport.mainProto,
				packet,
				&clientAddr,
				responsePc,
				time.Now(),
				true,
			) // respond synchronously, but only to cached/synthesized queries
			continue
		}
		go func() {
			defer proxy.clientsCountDec()
			proxy.processIncomingQuery("udp", proxy.xTransport.mainProto, packet, &clientAddr, responsePc, time.Now(), false)
		}()
	}
}

func (proxy *Proxy) tcpListener(acceptPc *net.TCPListener) {
	defer acceptPc.Close()
	for {
		clientPc, err := acceptPc.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !proxy.clientsCountInc() {
			dlog.Warnf("Too many incoming connections (max=%d)", proxy.maxClients)
			dlog.Debugf("Number of goroutines: %d", runtime.NumGoroutine())
			clientPc.Close()
			continue
		}
		go func() {
			defer clientPc.Close()
			defer proxy.clientsCountDec()
			dynamicTimeout := proxy.getDynamicTimeout()
			if err := clientPc.SetDeadline(time.Now().Add(dynamicTimeout)); err != nil {
				return
			}
			start := time.Now()
			packet, err := ReadPrefixed(clientPc)
			if err != nil {
				return
			}
			clientAddr := clientPc.RemoteAddr()
			proxy.processIncomingQuery("tcp", "tcp", packet, &clientAddr, clientPc, start, false)
		}()
	}
}

func (proxy *Proxy) udpListenerFromAddr(listenAddr *net.UDPAddr) error {
	listenConfig, err := proxy.udpListenerConfig()
	if err != nil {
		return err
	}
	listenAddrStr := listenAddr.String()
	network := "udp"
	isIPv4 := isDigit(listenAddrStr[0])
	if isIPv4 {
		network = "udp4"
	}
	clientPc, err := listenConfig.ListenPacket(context.Background(), network, listenAddrStr)
	if err != nil {
		return err
	}
	proxy.registerUDPListener(clientPc.(*net.UDPConn))
	dlog.Noticef("Now listening to %v [UDP]", listenAddr)
	return nil
}

func (proxy *Proxy) tcpListenerFromAddr(listenAddr *net.TCPAddr) error {
	listenConfig, err := proxy.tcpListenerConfig()
	if err != nil {
		return err
	}
	listenAddrStr := listenAddr.String()
	network := "tcp"
	isIPv4 := isDigit(listenAddrStr[0])
	if isIPv4 {
		network = "tcp4"
	}
	acceptPc, err := listenConfig.Listen(context.Background(), network, listenAddrStr)
	if err != nil {
		return err
	}
	proxy.registerTCPListener(acceptPc.(*net.TCPListener))
	dlog.Noticef("Now listening to %v [TCP]", listenAddr)
	return nil
}

func (proxy *Proxy) localDoHListenerFromAddr(listenAddr *net.TCPAddr) error {
	listenConfig, err := proxy.tcpListenerConfig()
	if err != nil {
		return err
	}
	listenAddrStr := listenAddr.String()
	network := "tcp"
	isIPv4 := isDigit(listenAddrStr[0])
	if isIPv4 {
		network = "tcp4"
	}
	acceptPc, err := listenConfig.Listen(context.Background(), network, listenAddrStr)
	if err != nil {
		return err
	}
	proxy.registerLocalDoHListener(acceptPc.(*net.TCPListener))
	dlog.Noticef("Now listening to https://%v%v [DoH]", listenAddr, proxy.localDoHPath)
	return nil
}

func (proxy *Proxy) startAcceptingClients() {
	for _, clientPc := range proxy.udpListeners {
		go proxy.udpListener(clientPc)
	}
	proxy.udpListeners = nil
	for _, acceptPc := range proxy.tcpListeners {
		go proxy.tcpListener(acceptPc)
	}
	proxy.tcpListeners = nil
	for _, acceptPc := range proxy.localDoHListeners {
		go proxy.localDoHListener(acceptPc)
	}
	proxy.localDoHListeners = nil
}

const anonymizedDNSHeaderSize = 8 + 2 + net.IPv6len + 2

func (proxy *Proxy) prepareForRelay(ip net.IP, port int, encryptedQuery *[]byte) {
	anonymizedDNSHeader := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00}
	relayedQuery := append(anonymizedDNSHeader, ip.To16()...)
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[0:2], uint16(port))
	relayedQuery = append(relayedQuery, tmp[:]...)
	relayedQuery = append(relayedQuery, *encryptedQuery...)
	*encryptedQuery = relayedQuery
}

func (proxy *Proxy) exchangeWithUDPServer(
	serverInfo *ServerInfo,
	sharedKey *[32]byte,
	encryptedQuery []byte,
	clientNonce []byte,
	queryEpoch uint64,
) ([]byte, error) {
	upstreamAddr := serverInfo.UDPAddr
	if serverInfo.Relay != nil && serverInfo.Relay.Dnscrypt != nil {
		upstreamAddr = serverInfo.Relay.Dnscrypt.RelayUDPAddr
		proxy.prepareForRelay(serverInfo.UDPAddr.IP, serverInfo.UDPAddr.Port, &encryptedQuery)
	}

	if proxyDialer := proxy.xTransport.proxyDialer; proxyDialer != nil {
		pc, err := (*proxyDialer).Dial("udp", upstreamAddr.String())
		if err != nil {
			return nil, err
		}
		defer pc.Close()
		encryptedResponse, err := udpExchangeWithRetry(pc, encryptedQuery, clientNonce, serverInfo.Timeout, serverInfo.Name)
		if err != nil {
			return nil, err
		}
		return proxy.Decrypt(serverInfo, sharedKey, encryptedResponse, clientNonce, queryEpoch)
	}

	pc, err := proxy.udpConnPool.Get(upstreamAddr)
	if err != nil {
		return nil, err
	}
	encryptedResponse, err := udpExchangeWithRetry(pc, encryptedQuery, clientNonce, serverInfo.Timeout, serverInfo.Name)
	if err != nil {
		proxy.udpConnPool.Discard(pc)
		return nil, err
	}
	decrypted, err := proxy.Decrypt(serverInfo, sharedKey, encryptedResponse, clientNonce, queryEpoch)
	if err != nil {
		proxy.udpConnPool.Discard(pc)
		return decrypted, err
	}
	proxy.udpConnPool.Put(upstreamAddr, pc)
	return decrypted, nil
}

func udpExchangeWithRetry(pc net.Conn, query []byte, clientNonce []byte, timeout time.Duration, serverName string) (response []byte, err error) {
	attemptTimeout := timeout / 2
	if attemptTimeout <= 0 {
		attemptTimeout = timeout
	}
	responsePrefix := slices.Concat(ServerMagic[:], clientNonce)
	buf := make([]byte, MaxDNSPacketSize)
	for attempt := range 2 {
		if attempt > 0 {
			dlog.Debugf("[%v] Retry on timeout", serverName)
		}
		if err = pc.SetDeadline(time.Now().Add(attemptTimeout)); err != nil {
			return nil, err
		}
		if _, err = pc.Write(query); err != nil {
			return nil, err
		}
		for {
			var n int
			if n, err = pc.Read(buf); err != nil {
				break
			}
			if bytes.HasPrefix(buf[:n], responsePrefix) {
				return buf[:n], nil
			}
		}
	}
	return nil, err
}

func (proxy *Proxy) exchangeWithTCPServer(
	serverInfo *ServerInfo,
	sharedKey *[32]byte,
	encryptedQuery []byte,
	clientNonce []byte,
	queryEpoch uint64,
) ([]byte, error) {
	upstreamAddr := serverInfo.TCPAddr
	if serverInfo.Relay != nil && serverInfo.Relay.Dnscrypt != nil {
		upstreamAddr = serverInfo.Relay.Dnscrypt.RelayTCPAddr
	}
	var err error
	var pc net.Conn
	proxyDialer := proxy.xTransport.proxyDialer
	if proxyDialer == nil {
		pc, err = net.DialTimeout("tcp", upstreamAddr.String(), serverInfo.Timeout)
	} else {
		pc, err = (*proxyDialer).Dial("tcp", upstreamAddr.String())
	}
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	if err := pc.SetDeadline(time.Now().Add(serverInfo.Timeout)); err != nil {
		return nil, err
	}
	if serverInfo.Relay != nil && serverInfo.Relay.Dnscrypt != nil {
		proxy.prepareForRelay(serverInfo.TCPAddr.IP, serverInfo.TCPAddr.Port, &encryptedQuery)
	}
	encryptedQuery, err = PrefixWithSize(encryptedQuery)
	if err != nil {
		return nil, err
	}
	if _, err := pc.Write(encryptedQuery); err != nil {
		return nil, err
	}
	encryptedResponse, err := ReadPrefixed(pc)
	if err != nil {
		return nil, err
	}
	return proxy.Decrypt(serverInfo, sharedKey, encryptedResponse, clientNonce, queryEpoch)
}

func (proxy *Proxy) clientsCountInc() bool {
	for {
		count := atomic.LoadUint32(&proxy.clientsCount)
		if count >= proxy.maxClients {
			return false
		}
		if atomic.CompareAndSwapUint32(&proxy.clientsCount, count, count+1) {
			dlog.Debugf("clients count: %d", count+1)
			return true
		}
	}
}

func (proxy *Proxy) clientsCountDec() {
	for {
		count := atomic.LoadUint32(&proxy.clientsCount)
		if count == 0 {
			// Already at zero, nothing to do
			break
		}
		if atomic.CompareAndSwapUint32(&proxy.clientsCount, count, count-1) {
			dlog.Debugf("clients count: %d", count-1)
			break
		}
		// CAS failed, retry with updated count
	}
}

func (proxy *Proxy) getDynamicTimeout() time.Duration {
	if proxy.timeoutLoadReduction <= 0.0 || proxy.maxClients == 0 {
		return proxy.timeout
	}

	currentClients := atomic.LoadUint32(&proxy.clientsCount)
	utilization := float64(currentClients) / float64(proxy.maxClients)

	// Use quartic (power 4) curve for slow decrease at low load, sharp decrease near limit
	utilization4 := utilization * utilization * utilization * utilization
	factor := 1.0 - (utilization4 * proxy.timeoutLoadReduction)
	if factor < 0.1 {
		factor = 0.1
	}

	dynamicTimeout := time.Duration(float64(proxy.timeout) * factor)
	dlog.Debugf("Dynamic timeout: %v (utilization: %.2f%%, factor: %.2f)", dynamicTimeout, utilization*100, factor)

	return dynamicTimeout
}

func (proxy *Proxy) processIncomingQuery(
	clientProto string,
	serverProto string,
	query []byte,
	clientAddr *net.Addr,
	clientPc net.Conn,
	start time.Time,
	onlyCached bool,
) []byte {
	// Initialize metrics for this query
	clientAddrStr := "unknown"
	if clientAddr != nil {
		clientAddrStr = (*clientAddr).String()
	}
	dlog.Debugf("Processing incoming query from %s", clientAddrStr)

	// Validate the query
	var response []byte
	if !validateQuery(query) {
		return response
	}

	// Initialize plugin state
	pluginsState := NewPluginsState(proxy, clientProto, clientAddr, serverProto, start)

	var serverInfo *ServerInfo
	var serverName string = "-"

	// Apply query plugins with lazy server selection
	query, err := pluginsState.ApplyQueryPlugins(
		&proxy.pluginsGlobals,
		query,
		func() (*ServerInfo, bool) {
			// Only get server info once when actually needed
			if serverInfo == nil {
				serverInfo = proxy.serversInfo.getOne()
				if serverInfo != nil {
					serverName = serverInfo.Name
				}
			}
			if serverInfo == nil {
				return nil, false
			}
			needsPadding := (serverInfo.Proto == stamps.StampProtoTypeDoH ||
				serverInfo.Proto == stamps.StampProtoTypeTLS)
			return serverInfo, needsPadding
		},
	)
	if err != nil {
		dlog.Debugf("Plugins failed: %v", err)
		pluginsState.action = PluginsActionDrop
		pluginsState.returnCode = PluginsReturnCodeDrop
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		return response
	}
	if !validateQuery(query) {
		return response
	}

	// Handle query plugin actions
	if pluginsState.action == PluginsActionDrop {
		pluginsState.returnCode = PluginsReturnCodeDrop
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		return response
	}

	// Handle synthesized responses from plugins
	if pluginsState.synthResponse != nil {
		response, err = handleSynthesizedResponse(&pluginsState, pluginsState.synthResponse)
		if err != nil {
			return response
		}
	}

	// Return early if only cached results are requested
	if onlyCached {
		if len(response) == 0 {
			return response
		}
		serverInfo = nil
	}

	// Process query with a DNS server if there's no cached response
	// Note: if serverInfo is still nil here, we need to get it
	if len(response) == 0 {
		if serverInfo == nil {
			serverInfo = proxy.serversInfo.getOne()
			if serverInfo != nil {
				serverName = serverInfo.Name
			}
		}
		if serverInfo != nil {
			pluginsState.serverName = serverName
			if serverInfo.Relay != nil {
				pluginsState.relayName = serverInfo.Relay.Name
			}

			exchangeResponse, err := handleDNSExchange(proxy, serverInfo, &pluginsState, query, serverProto)

			// Update server statistics for WP2 strategy
			success := (err == nil && exchangeResponse != nil && !pluginsState.servedStale)
			proxy.serversInfo.updateServerStats(serverName, success)

			if err != nil || exchangeResponse == nil {
				return response
			}

			response = exchangeResponse

			// Process the response through plugins
			processedResponse, err := processPlugins(proxy, &pluginsState, query, serverInfo, response)
			if err != nil {
				return nil
			}

			response = processedResponse
		}
	}

	// Validate the response before sending
	if len(response) < MinDNSPacketSize || len(response) > MaxDNSPacketSize {
		if len(response) == 0 {
			pluginsState.returnCode = PluginsReturnCodeNotReady
		} else {
			pluginsState.returnCode = PluginsReturnCodeParseError
		}
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		if serverInfo != nil {
			serverInfo.noticeFailure(proxy)
		}
		return response
	}

	// Send the response back to the client
	sendResponse(proxy, &pluginsState, response, clientProto, clientAddr, clientPc)

	// Apply logging plugins
	pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)

	// Update monitoring metrics
	updateMonitoringMetrics(proxy, &pluginsState)

	return response
}

func (proxy *Proxy) stopMonitoringUI() {
	proxy.monitoringMu.Lock()
	proxy.monitoringStopped = true
	ui := proxy.monitoringInstance
	proxy.monitoringMu.Unlock()
	if ui != nil {
		_ = ui.Stop()
	}
}

func NewProxy() *Proxy {
	return &Proxy{
		serversInfo: NewServersInfo(),
		udpConnPool: NewUDPConnPool(),
	}
}
