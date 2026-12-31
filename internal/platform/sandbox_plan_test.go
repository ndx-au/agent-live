package platform

import "testing"

// TestOpenBSDSandboxPlanM2TransportMatrix covers the P04 policy matrix: the
// "inet" promise appears only when a loopback TCP listener is enabled, and a
// --http-socket in a different directory is unveiled alongside --socket.
func TestOpenBSDSandboxPlanM2TransportMatrix(t *testing.T) {
	base := func() SandboxConfig {
		return SandboxConfig{
			AuthReloadEnabled:   true,
			ConfigDir:           "/etc/alchat",
			AuthorizedKeysPath:  "/etc/alchat/authorized_keys.json",
			DenyKeysDir:         "/etc/alchat/keys",
			DaemonManagedSocket: true,
			SocketDir:           "/var/run/alchat",
		}
	}
	cases := []struct {
		name         string
		mut          func(*SandboxConfig)
		wantPromises string
		wantUnveils  []UnveilRule
	}{
		{
			name:         "UDS only (M1 default) has no inet",
			mut:          func(*SandboxConfig) {},
			wantPromises: "stdio unix rpath cpath flock",
		},
		{
			name:         "loopback TCP listener adds inet",
			mut:          func(c *SandboxConfig) { c.AllowInet = true },
			wantPromises: "stdio unix inet rpath cpath flock",
		},
		{
			name: "http socket in same dir dedups unveil",
			mut: func(c *SandboxConfig) {
				c.AdditionalSocketDirs = []string{"/var/run/alchat/"}
			},
			wantPromises: "stdio unix rpath cpath flock",
		},
		{
			name: "http socket in different dir is unveiled rwc",
			mut: func(c *SandboxConfig) {
				c.AllowInet = true
				c.AdditionalSocketDirs = []string{"/var/run/alchat-http"}
			},
			wantPromises: "stdio unix inet rpath cpath flock",
			wantUnveils: []UnveilRule{
				{Path: "/etc/alchat", Perms: "r"},
				{Path: "/etc/alchat/authorized_keys.json", Perms: "r"},
				{Path: "/etc/alchat/keys", Perms: ""},
				{Path: "/var/run/alchat", Perms: "rwc"},
				{Path: "/var/run/alchat-http", Perms: "rwc"},
			},
		},
		{
			name: "activated primary + owned http socket only",
			mut: func(c *SandboxConfig) {
				c.SocketDir = "/var/run/alchat-http"
				c.AdditionalSocketDirs = nil
			},
			wantPromises: "stdio unix rpath cpath flock",
		},
		{
			name: "additional dirs ignored when no daemon-managed socket",
			mut: func(c *SandboxConfig) {
				c.DaemonManagedSocket = false
				c.AdditionalSocketDirs = []string{"/var/run/alchat-http"}
				c.AllowInet = true
			},
			wantPromises: "stdio unix inet rpath",
			wantUnveils: []UnveilRule{
				{Path: "/etc/alchat", Perms: "r"},
				{Path: "/etc/alchat/authorized_keys.json", Perms: "r"},
				{Path: "/etc/alchat/keys", Perms: ""},
			},
		},
		{
			name: "filesystem NOTIFY_SOCKET unveiled w while abstract ignored",
			mut: func(c *SandboxConfig) {
				c.DaemonManagedSocket = false
				c.NotifySocket = "/tmp/notify.sock"
			},
			wantPromises: "stdio unix rpath",
			wantUnveils: []UnveilRule{
				{Path: "/etc/alchat", Perms: "r"},
				{Path: "/etc/alchat/authorized_keys.json", Perms: "r"},
				{Path: "/etc/alchat/keys", Perms: ""},
				{Path: "/tmp/notify.sock", Perms: "w"},
			},
		},
		{
			name: "outbound ndx-broker-socket in separate dir unveiled w without inet",
			mut: func(c *SandboxConfig) {
				c.BrokerSocket = "/run/ndx-netd/broker.sock"
			},
			wantPromises: "stdio unix rpath cpath flock",
			wantUnveils: []UnveilRule{
				{Path: "/etc/alchat", Perms: "r"},
				{Path: "/etc/alchat/authorized_keys.json", Perms: "r"},
				{Path: "/etc/alchat/keys", Perms: ""},
				{Path: "/var/run/alchat", Perms: "rwc"},
				{Path: "/run/ndx-netd/broker.sock", Perms: "w"},
			},
		},
		{
			name: "shared-group allow_gids unveils /etc/passwd and /etc/group r with rpath",
			mut: func(c *SandboxConfig) {
				c.AuthReloadEnabled = false
				c.DaemonManagedSocket = false
				c.SupplementaryGroupLookup = true
			},
			wantPromises: "stdio unix rpath",
			wantUnveils: []UnveilRule{
				{Path: "/etc/passwd", Perms: "r"},
				{Path: "/etc/group", Perms: "r"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mut(&cfg)
			plan := BuildOpenBSDSandboxPlan(cfg)
			if plan.Promises != tc.wantPromises {
				t.Fatalf("promises = %q, want %q", plan.Promises, tc.wantPromises)
			}
			if tc.wantUnveils != nil {
				if len(plan.Unveils) != len(tc.wantUnveils) {
					t.Fatalf("unveils = %+v, want %+v", plan.Unveils, tc.wantUnveils)
				}
				for i := range tc.wantUnveils {
					if plan.Unveils[i] != tc.wantUnveils[i] {
						t.Fatalf("unveil[%d] = %+v, want %+v", i, plan.Unveils[i], tc.wantUnveils[i])
					}
				}
			}
			for _, u := range plan.Unveils {
				if u.Path == "" {
					t.Fatalf("empty unveil path in %+v", plan.Unveils)
				}
			}
		})
	}
}
