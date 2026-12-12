package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/pb"
)

func TestParseInventoryOutput(t *testing.T) {
	t.Run("linux", func(t *testing.T) {
		raw := strings.Join([]string{
			"RDINV|hostname=web-01",
			"RDINV|platform=Linux 6.1.0-18-amd64 x86_64",
			"RDINV|distro=Debian GNU/Linux 12 (bookworm)",
			"RDINV|uptime=up 2 weeks, 3 days, 4 hours, 5 minutes",
			"RDINV|cpu=8",
			"RDINV|load=0.42",
			"RDINV|mem=4294967296/17179869184",
			"RDINV|disk=53687091200/107374182400",
		}, "\n")
		got := parseInventoryOutput(raw, &pb.PeerInfo{Platform: "Linux"}, caps.OSLinux)
		if got.OS != "linux" || got.Hostname != "web-01" {
			t.Fatalf("got %+v", got)
		}
		if got.Platform != "Debian GNU/Linux 12 (bookworm) (x86_64)" {
			t.Fatalf("platform = %q", got.Platform)
		}
		if got.Uptime != "17d 4h" {
			t.Fatalf("uptime = %q", got.Uptime)
		}
		if got.CPU != "8c (load 0.42)" {
			t.Fatalf("cpu = %q", got.CPU)
		}
		if got.Memory != "4.0 GiB / 16.0 GiB" {
			t.Fatalf("memory = %q", got.Memory)
		}
		if got.DiskFree != "50.0 GiB / 100.0 GiB" {
			t.Fatalf("disk = %q", got.DiskFree)
		}
	})

	t.Run("macos", func(t *testing.T) {
		raw := strings.Join([]string{
			"RDINV|hostname=mac-studio",
			"RDINV|platform=Darwin 23.5.0 arm64",
			"RDINV|distro=macOS 14.5",
			"RDINV|uptime=20:30  up 5 days,  4:12, 2 users, load averages: 1.23 1.45 1.50",
			"RDINV|cpu=12",
			"RDINV|load=1.23",
			"RDINV|mem=17179869184/68719476736",
			"RDINV|disk=214748364800/1073741824000",
		}, "\n")
		got := parseInventoryOutput(raw, &pb.PeerInfo{Platform: "Mac OS"}, caps.OSMacOS)
		if got.OS != "macos" || got.Hostname != "mac-studio" {
			t.Fatalf("got %+v", got)
		}
		if got.Platform != "macOS 14.5 (arm64)" {
			t.Fatalf("platform = %q", got.Platform)
		}
		if got.Uptime != "5d 4h" {
			t.Fatalf("uptime = %q", got.Uptime)
		}
		if got.CPU != "12c (load 1.23)" {
			t.Fatalf("cpu = %q", got.CPU)
		}
		if got.Memory != "16.0 GiB / 64.0 GiB" {
			t.Fatalf("memory = %q", got.Memory)
		}
		if got.DiskFree != "200.0 GiB / 1000.0 GiB" {
			t.Fatalf("disk = %q", got.DiskFree)
		}
	})

	t.Run("windows_with_raw_echo", func(t *testing.T) {
		raw := strings.Join([]string{
			`PS C:\Users\alice> powershell -NoProfile -NonInteractive -Command "Write-Output ('RDINV|hostname='+$env:COMPUTERNAME)"`,
			"RDINV|hostname=WIN-OFFICE-01\r",
			"RDINV|platform=Microsoft Windows 11 Pro AMD64\r",
			"RDINV|uptime_s=90061\r",
			"RDINV|cpu=16\r",
			"RDINV|mem=8589934592/34359738368\r",
			"RDINV|disk=128849018880/515396075520\r",
			`PS C:\Users\alice> `,
		}, "\n")
		got := parseInventoryOutput(raw, &pb.PeerInfo{Platform: "Windows"}, caps.OSWindows)
		if got.OS != "windows" || got.Hostname != "WIN-OFFICE-01" {
			t.Fatalf("got %+v", got)
		}
		if got.Platform != "Microsoft Windows 11 Pro AMD64" {
			t.Fatalf("platform = %q", got.Platform)
		}
		if got.Uptime != "1d 1h" {
			t.Fatalf("uptime = %q", got.Uptime)
		}
		if got.CPU != "16c" {
			t.Fatalf("cpu = %q", got.CPU)
		}
		if got.Memory != "8.0 GiB / 32.0 GiB" {
			t.Fatalf("memory = %q", got.Memory)
		}
		if got.DiskFree != "120.0 GiB / 480.0 GiB" {
			t.Fatalf("disk = %q", got.DiskFree)
		}
	})

	t.Run("fallback_peerinfo", func(t *testing.T) {
		got := parseInventoryOutput("unrelated output\n", &pb.PeerInfo{
			Hostname: "fallback-host",
			Platform: "Linux",
		}, caps.OSUnknown)
		if got.OS != "linux" || got.Platform != "Linux" || got.Hostname != "fallback-host" {
			t.Fatalf("got %+v", got)
		}
	})
}

func TestFormatUptime(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"up 45 minutes", "45m"},
		{"up 1 day, 2 hours, 15 minutes", "1d 2h"},
		{"20:30:01 up 14 days,  3:22,  1 user,  load average: 0.12, 0.08, 0.05", "14d 3h"},
		{"10:00 up  3:22, 2 users, load averages: 1.00 1.00 1.00", "3h 22m"},
		{"10:00 up 12 mins, 1 user", "12m"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := formatUptime(tc.in); got != tc.want {
			t.Errorf("formatUptime(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDefaultInventoryCommand(t *testing.T) {
	for _, osFam := range []caps.OS{caps.OSLinux, caps.OSMacOS, caps.OSWindows, caps.OSUnknown} {
		cmd, ok := defaultInventoryCommand(osFam)
		if !ok || cmd == "" {
			t.Fatalf("defaultInventoryCommand(%s) = (%q, %v)", osFam, cmd, ok)
		}
	}
	for _, osFam := range []caps.OS{caps.OSAndroid, caps.OSIOS} {
		if _, ok := defaultInventoryCommand(osFam); ok {
			t.Fatalf("expected unsupported for %s", osFam)
		}
	}
}

func TestFleetInventoryE2E(t *testing.T) {
	startFleet(t)

	orig := inventoryCmdFunc
	inventoryCmdFunc = func(osFamily caps.OS) (string, bool) {
		return "echo RDINV|hostname=e2e-host", true
	}
	t.Cleanup(func() { inventoryCmdFunc = orig })

	// Default (all devices): alpha, beta, gamma ok; delta offline -> exit 3.
	out, errOut, code := runCLI(t, "inventory")
	if code != exitFleetUnreachable {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	if !strings.Contains(out, "DEVICE") || !strings.Contains(out, "e2e-host") || !strings.Contains(out, "offline") {
		t.Fatalf("unexpected table out %q", out)
	}
	if !strings.Contains(errOut, "4 devices: 3 ok, 1 offline") {
		t.Fatalf("unexpected summary err %q", errOut)
	}

	// --skip-offline: only online devices, exit 0.
	out, _, code = runCLI(t, "inventory", "-q", "--skip-offline", "-t", "all")
	if code != 0 || strings.Contains(out, "delta") || strings.Count(out, "e2e-host") != 3 {
		t.Fatalf("skip-offline: code %d, out %q", code, out)
	}

	// --json with -t: structured NDJSON output.
	out, _, code = runCLI(t, "inventory", "--json", "-t", "alpha", "-t", "beta")
	rs := ndjson(t, out)
	if code != 0 || len(rs) != 2 {
		t.Fatalf("json: code %d, out %q", code, out)
	}
	if rs["alpha"]["status"] != "ok" || rs["alpha"]["hostname"] != "e2e-host" || rs["alpha"]["os"] != "linux" {
		t.Fatalf("alpha json = %+v", rs["alpha"])
	}

	// Positional target and -T file.
	out, _, code = runCLI(t, "inventory", "-q", "--json", "alpha")
	rs = ndjson(t, out)
	if code != 0 || len(rs) != 1 || rs["alpha"]["hostname"] != "e2e-host" {
		t.Fatalf("positional: code %d, out %q", code, out)
	}

	list := filepath.Join(t.TempDir(), "hosts.txt")
	os.WriteFile(list, []byte("beta\n"), 0o644)
	out, _, code = runCLI(t, "inventory", "-q", "--json", "-T", list)
	rs = ndjson(t, out)
	if code != 0 || len(rs) != 1 || rs["beta"]["hostname"] != "e2e-host" {
		t.Fatalf("-T: code %d, out %q", code, out)
	}

	// Unsupported fleet flags for inventory return usage error (code 2).
	if _, _, code = runCLI(t, "inventory", "--group-output", "alpha"); code != 2 {
		t.Fatalf("--group-output: code %d", code)
	}
	if _, _, code = runCLI(t, "inventory", "--out-dir", t.TempDir(), "alpha"); code != 2 {
		t.Fatalf("--out-dir: code %d", code)
	}
}
