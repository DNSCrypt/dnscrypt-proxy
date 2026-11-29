package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	iradix "github.com/hashicorp/go-immutable-radix/v2"
	"github.com/jedisct1/dlog"
	"github.com/k-sone/critbitgo"
)

func TestLoadIPRulesErrorLineNumbers(t *testing.T) {
	logFile, err := os.Create(filepath.Join(t.TempDir(), "errors.log"))
	if err != nil {
		t.Fatal(err)
	}
	oldFD, oldLevel := dlog.GetFileDescriptor(), dlog.LogLevel()
	dlog.UseSyslog(false)
	dlog.SetFileDescriptor(logFile)
	dlog.SetLogLevel(dlog.SeverityError)
	t.Cleanup(func() {
		dlog.SetFileDescriptor(oldFD)
		dlog.SetLogLevel(oldLevel)
		logFile.Close()
	})

	for _, tt := range []struct {
		name     string
		rule     string
		networks *critbitgo.Net
	}{
		{"short rule", "*", critbitgo.NewNet()},
		{"empty prefix", ".*", critbitgo.NewNet()},
		{"embedded wildcard", "192.*.2", critbitgo.NewNet()},
		{"invalid CIDR", "192.0.2.0/33", critbitgo.NewNet()},
		{"missing network table", "192.0.2.0/24", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := logFile.Truncate(0); err != nil {
				t.Fatal(err)
			}
			if _, err := logFile.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			ips := make(map[string]any)
			if _, err := LoadIPRules("# Rules\n\n"+tt.rule+"\n192.0.2.1\n", iradix.New[struct{}](), ips, tt.networks); err != nil {
				t.Fatal(err)
			}
			if ips["192.0.2.1"] != true {
				t.Error("valid rule after the error was not loaded")
			}
			log, err := os.ReadFile(logFile.Name())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(log), "line 3") {
				t.Errorf("error log should identify line 3: %s", log)
			}
		})
	}
}

func TestExtractClientIPStr(t *testing.T) {
	tests := []struct {
		name         string
		pluginsState *PluginsState
		wantIP       string
		wantOK       bool
	}{
		{
			name: "nil clientAddr should return empty",
			pluginsState: &PluginsState{
				clientProto: "tcp",
				clientAddr:  nil,
			},
			wantIP: "",
			wantOK: false,
		},
		{
			name: "valid UDP address",
			pluginsState: &PluginsState{
				clientProto: "udp",
				clientAddr: func() *net.Addr {
					addr := net.Addr(
						&net.UDPAddr{
							IP:   net.ParseIP("192.168.1.1"),
							Port: 53,
						},
					)
					return &addr
				}(),
			},
			wantIP: "192.168.1.1",
			wantOK: true,
		},
		{
			name: "valid TCP address",
			pluginsState: &PluginsState{
				clientProto: "tcp",
				clientAddr: func() *net.Addr {
					addr := net.Addr(
						&net.TCPAddr{
							IP:   net.ParseIP("10.0.0.1"),
							Port: 53,
						},
					)
					return &addr
				}(),
			},
			wantIP: "10.0.0.1",
			wantOK: true,
		},
		{
			name: "unknown protocol",
			pluginsState: &PluginsState{
				clientProto: "unknown",
				clientAddr: func() *net.Addr {
					addr := net.Addr(
						&net.TCPAddr{
							IP:   net.ParseIP("10.0.0.1"),
							Port: 53,
						},
					)
					return &addr
				}(),
			},
			wantIP: "",
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotIP, gotOK := ExtractClientIPStr(tt.pluginsState)
			if gotIP != tt.wantIP {
				t.Errorf("ExtractClientIPStr() IP = %v, want %v", gotIP, tt.wantIP)
			}
			if gotOK != tt.wantOK {
				t.Errorf("ExtractClientIPStr() OK = %v, want %v", gotOK, tt.wantOK)
			}
		})
	}
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTrimAndStripInlineComments(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"example.com # issue #42", "example.com"},
		{"example.com # see https://example.com/#frag", "example.com"},
		{"  # comment #2", ""},
		{"example.com#notacomment", "example.com#notacomment"},
		{"  example.com\t# tab comment", "example.com"},
	}
	for _, tt := range tests {
		if got := TrimAndStripInlineComments(tt.in); got != tt.want {
			t.Errorf("TrimAndStripInlineComments(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestExtractHostAndPort(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantPort int
	}{
		{"2606:4700:4700::1111", "2606:4700:4700::1111", 53},
		// Ports aren't range checked here.
		{"127.0.0.1:127304", "127.0.0.1", 127304},
	}
	for _, tt := range tests {
		if host, port := ExtractHostAndPort(tt.in, 53); host != tt.wantHost || port != tt.wantPort {
			t.Errorf("ExtractHostAndPort(%q) = (%q, %d), want (%q, %d)", tt.in, host, port, tt.wantHost, tt.wantPort)
		}
	}
}

func TestIsIPAndPort(t *testing.T) {
	tests := []struct {
		in      string
		wantErr bool
	}{
		{"1.1.1.1:+53", true},
		{"1.1.1.1:0", true},
		{"2606:4700:4700::1111", true},
		{"[2606:4700:4700::1111]:53", false},
	}
	for _, tt := range tests {
		if err := isIPAndPort(tt.in); (err != nil) != tt.wantErr {
			t.Errorf("isIPAndPort(%q) error = %v, want error: %v", tt.in, err, tt.wantErr)
		}
	}
}
