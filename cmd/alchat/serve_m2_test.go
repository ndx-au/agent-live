package main

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/platform"
	"github.com/ndx-au/agent-live/internal/uds"
)

// TestBuildSandboxConfigM2Matrix verifies serve derives the OpenBSD pledge and
// unveil inputs from the active transport set: "inet" only when a loopback TCP
// listener is bound, and every daemon-owned socket directory unveiled.
func TestBuildSandboxConfigM2Matrix(t *testing.T) {
	dir := shortTestDir(t)
	otherDir := filepath.Join(dir, "other")
	primary, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(dir, "p.sock")})
	if err != nil {
		t.Fatalf("Listen primary: %v", err)
	}
	defer primary.Close()
	sameDirHTTP, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(dir, "h.sock")})
	if err != nil {
		t.Fatalf("Listen http socket in same dir: %v", err)
	}
	defer sameDirHTTP.Close()
	otherHTTP, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(otherDir, "h.sock")})
	if err != nil {
		t.Fatalf("Listen http socket in other dir: %v", err)
	}
	defer otherHTTP.Close()

	rawActivated, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "a.sock"), Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix activated: %v", err)
	}
	activated, err := uds.WrapActivatedUnixListener(rawActivated, "")
	if err != nil {
		t.Fatalf("WrapActivatedUnixListener: %v", err)
	}
	defer activated.Close()

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcp.Close()

	cfg := &config.ServeConfig{ConfigDir: filepath.Join(dir, "cfg")}
	cases := []struct {
		name         string
		ts           *transportSet
		wantPromises string
		wantDirs     []string
	}{
		{"uds only", &transportSet{primary: primary}, "stdio unix rpath cpath flock", []string{dir}},
		{"grpc tcp adds inet", &transportSet{primary: primary, grpcTCP: tcp}, "stdio unix inet rpath cpath flock", []string{dir}},
		{"http tcp adds inet", &transportSet{primary: primary, httpTCP: tcp}, "stdio unix inet rpath cpath flock", []string{dir}},
		{"http socket same dir", &transportSet{primary: primary, httpUnix: sameDirHTTP}, "stdio unix rpath cpath flock", []string{dir}},
		{"http socket other dir", &transportSet{primary: primary, httpUnix: otherHTTP}, "stdio unix rpath cpath flock", []string{dir, otherDir}},
		{"activated primary only", &transportSet{primary: activated}, "stdio unix rpath", nil},
		{"activated primary + owned http socket", &transportSet{primary: activated, httpUnix: otherHTTP, httpTCP: tcp}, "stdio unix inet rpath cpath flock", []string{otherDir}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := buildSandboxConfig(cfg, tc.ts)
			plan := platform.BuildOpenBSDSandboxPlan(sc)
			if plan.Promises != tc.wantPromises {
				t.Fatalf("promises = %q, want %q", plan.Promises, tc.wantPromises)
			}
			var gotDirs []string
			for _, u := range plan.Unveils {
				if u.Perms == "rwc" {
					gotDirs = append(gotDirs, u.Path)
				}
			}
			if strings.Join(gotDirs, ",") != strings.Join(tc.wantDirs, ",") {
				t.Fatalf("rwc unveils = %v, want %v", gotDirs, tc.wantDirs)
			}
		})
	}

	// Endpoint URIs cover every active listener in a stable order.
	ts := &transportSet{primary: primary, grpcTCP: tcp, httpTCP: tcp, httpUnix: otherHTTP}
	got := strings.Join(ts.endpoints(), ",")
	want := strings.Join([]string{
		"unix://" + primary.Path(),
		"grpc://" + tcp.Addr().String(),
		"http://" + tcp.Addr().String(),
		"http+unix://" + otherHTTP.Path(),
	}, ",")
	if got != want {
		t.Fatalf("endpoints = %s, want %s", got, want)
	}
}
