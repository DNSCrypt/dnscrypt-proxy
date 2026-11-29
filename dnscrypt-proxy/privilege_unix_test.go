//go:build !windows

package main

import (
	"slices"
	"testing"
)

// -config is replaced by the absolute path, and -child is added.
func TestBuildChildExecArgs(t *testing.T) {
	const config = "/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
	tests := []struct {
		args []string
		want []string
	}{
		{
			[]string{"./dnscrypt-proxy", "-pidfile", "/run/dnscrypt-proxy.pid", "-config", "rel/dnscrypt-proxy.toml", "-netprobe-timeout=5", "--", "extra"},
			[]string{"./dnscrypt-proxy", "-pidfile", "/run/dnscrypt-proxy.pid", "-netprobe-timeout=5", "-config", config, "-child", "--", "extra"},
		},
		{
			[]string{"./dnscrypt-proxy", "-config=rel/dnscrypt-proxy.toml", "-pidfile=/run/p.pid"},
			[]string{"./dnscrypt-proxy", "-pidfile=/run/p.pid", "-config", config, "-child"},
		},
	}
	for _, tt := range tests {
		if got := buildChildExecArgs(tt.args, config); !slices.Equal(got, tt.want) {
			t.Errorf("buildChildExecArgs(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
}
