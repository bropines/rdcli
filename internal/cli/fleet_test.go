package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/testpeer"
)

// startFleet runs one fake server answering for four devices: alpha, beta
// and gamma online, delta offline.
func startFleet(t *testing.T) *testpeer.Server {
	t.Helper()
	srv := testpeer.Start(t, testpeer.Options{
		Password:   "pw",
		Devices:    []string{"222", "333"},
		OfflineIDs: []string{"444"},
		Files:      map[string]string{"/home/alice/notes.txt": "hello", "/home/alice/docs/a.txt": "a"},
	})
	dir := t.TempDir()
	t.Setenv("RDCLI_CONFIG", filepath.Join(dir, "config.json"))
	t.Setenv("RDCLI_PASSWORD", "pw")
	for _, k := range []string{"RDCLI_ID_SERVER", "RDCLI_RELAY", "RDCLI_KEY", "RDCLI_TOKEN"} {
		t.Setenv(k, "")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key}
	cfg.DefaultServer = "test"
	for id, alias := range map[string]string{testDevice: "alpha", "222": "beta", "333": "gamma", "444": "delta"} {
		cfg.Peers[id] = &config.Peer{Alias: alias}
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	return srv
}

// runCLI runs an rdcli command and returns its output and exit code.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var o, e bytes.Buffer
	fleetStdout, fleetStderr = &o, &e
	defer func() { fleetStdout, fleetStderr = os.Stdout, os.Stderr }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, c := range commands {
		if c.name == args[0] {
			code = report(c.run(ctx, args[1:]))
			return o.String(), e.String(), code
		}
	}
	t.Fatalf("no command %q", args[0])
	return
}

func ndjson(t *testing.T, s string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, line := range splitLines(s) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not JSON: %q", line)
		}
		out[m["alias"].(string)] = m
	}
	return out
}

func TestFleetExec(t *testing.T) {
	startFleet(t)

	out, errOut, code := runCLI(t, "shell", "-q", "-t", "alpha", "-t", "beta", "-c", "echo hi")
	if code != 0 || !strings.Contains(out, "[alpha] hi\n") || !strings.Contains(out, "[beta] hi\n") {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}

	// A selector reaches the offline one too: exit 3, unless skipped.
	out, errOut, code = runCLI(t, "shell", "-t", "alias:*a", "-c", "echo hi")
	if code != exitFleetUnreachable || !strings.Contains(out, "[delta] rdcli: the device is offline") ||
		!strings.Contains(errOut, "4 devices") || !strings.Contains(errOut, "offline") {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	out, _, code = runCLI(t, "shell", "-q", "--skip-offline", "-t", "alias:*a", "-c", "echo hi")
	if code != 0 || strings.Contains(out, "delta") || strings.Count(out, "hi\n") != 3 {
		t.Fatalf("code %d, out %q", code, out)
	}

	// A failing command: exit 1, with the code in the JSON.
	out, _, code = runCLI(t, "shell", "--json", "-t", "beta", "-t", "gamma", "-c", "code 5")
	rs := ndjson(t, out)
	if code != exitFleetFailed || len(rs) != 2 || rs["beta"]["status"] != "exit_nonzero" || rs["beta"]["exit_code"] != 5.0 || rs["gamma"]["device"] != "333" {
		t.Fatalf("code %d, out %q", code, out)
	}

	// Identical output is printed once.
	out, _, code = runCLI(t, "shell", "-q", "--group-output", "--skip-offline", "-t", "all", "-c", "echo same")
	if code != 0 || strings.Count(out, "same\n") != 1 || !strings.Contains(out, "=== 3 device(s): ") {
		t.Fatalf("code %d, out %q", code, out)
	}

	// -T: a file of IDs and aliases, with comments.
	list := filepath.Join(t.TempDir(), "targets")
	os.WriteFile(list, []byte("# the office\nalpha\n333  # gamma\n\n"), 0o644)
	out, _, code = runCLI(t, "shell", "-q", "-T", list, "-c", "echo x")
	if code != 0 || !strings.Contains(out, "[alpha] x") || !strings.Contains(out, "[gamma] x") || strings.Contains(out, "beta") {
		t.Fatalf("code %d, out %q", code, out)
	}

	// An interactive shell is for one device.
	if _, _, code = runCLI(t, "shell", "-t", "alpha"); code != 2 {
		t.Fatalf("shell -t without -c: code %d", code)
	}
	if _, _, code = runCLI(t, "shell", "-t", "alpha", "-c", "x", testDevice); code != 2 {
		t.Fatalf("shell -t with a device: code %d", code)
	}
}

func TestFleetCanaryAndStop(t *testing.T) {
	startFleet(t)

	// The canary fails: the rest are not started.
	out, _, code := runCLI(t, "shell", "--json", "--canary", "1", "-t", testDevice, "-t", "222", "-t", "333", "-c", "code 2")
	rs := ndjson(t, out)
	if code != exitFleetUnreachable || rs["alpha"]["status"] != "exit_nonzero" || len(rs) != 1 {
		t.Fatalf("code %d, out %q", code, out)
	}
	// The canary passes: everyone runs.
	out, _, code = runCLI(t, "shell", "--json", "--canary", "1", "-t", testDevice, "-t", "222", "-t", "333", "-c", "echo ok")
	if rs = ndjson(t, out); code != 0 || len(rs) != 3 {
		t.Fatalf("code %d, out %q", code, out)
	}

	// One at a time, stop once more than 30% failed (the first one).
	out, errOut, code := runCLI(t, "shell", "--json", "--parallel", "1", "--stop-on-fail", "30%", "-t", testDevice, "-t", "222", "-t", "333", "-c", "code 1")
	if rs = ndjson(t, out); code != exitFleetUnreachable || len(rs) != 1 {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	if _, _, code = runCLI(t, "shell", "--stop-on-fail", "lots", "-t", testDevice, "-c", "x"); code != 2 {
		t.Fatalf("bad --stop-on-fail: code %d", code)
	}
}

func TestFleetFiles(t *testing.T) {
	srv := startFleet(t)

	out, _, code := runCLI(t, "ls", "-q", "-t", "alpha", "-t", "beta")
	if code != 0 || !strings.Contains(out, "[alpha] notes.txt") || !strings.Contains(out, "[beta] docs/") {
		t.Fatalf("code %d, out %q", code, out)
	}

	// Download from each device into dst/<device>/.
	dst := t.TempDir()
	out, _, code = runCLI(t, "cp", "-q", "-t", "alpha", "-t", "beta", ":notes.txt", dst)
	if code != 0 || !strings.Contains(out, "[beta] :notes.txt: 1 files") {
		t.Fatalf("code %d, out %q", code, out)
	}
	for _, name := range []string{"alpha", "beta"} {
		if b, err := os.ReadFile(filepath.Join(dst, name, "notes.txt")); err != nil || string(b) != "hello" {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	_, _, code = runCLI(t, "cp", "-q", "-r", "-t", "gamma", ":docs", dst)
	if b, err := os.ReadFile(filepath.Join(dst, "gamma", "docs", "a.txt")); code != 0 || err != nil || string(b) != "a" {
		t.Fatalf("code %d: %q %v", code, b, err)
	}

	// Upload to each device.
	src := filepath.Join(t.TempDir(), "up.txt")
	os.WriteFile(src, []byte("uploaded"), 0o644)
	if _, _, code = runCLI(t, "cp", "-q", "-t", "alpha", "-t", "gamma", src, ":/tmp/"); code != 0 {
		t.Fatalf("upload: code %d", code)
	}
	if got, _ := srv.FS.File("/tmp/up.txt"); string(got) != "uploaded" {
		t.Fatalf("uploaded %q", got)
	}

	// Both sides local, or a file as the download folder: usage errors.
	if _, _, code = runCLI(t, "cp", "-t", "alpha", src, dst); code != 2 {
		t.Fatalf("cp without :path: code %d", code)
	}
	if _, _, code = runCLI(t, "cp", "-t", "alpha", ":notes.txt", src); code != 2 {
		t.Fatalf("cp into a file: code %d", code)
	}
}

func TestFleetOnline(t *testing.T) {
	startFleet(t)
	out, errOut, code := runCLI(t, "online")
	if code != 0 || !strings.Contains(errOut, "3 of 4 online") {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	lines := splitLines(out)
	if len(lines) != 5 || !strings.HasPrefix(lines[4], "delta") || !strings.Contains(lines[4], "no") {
		t.Fatalf("out %q", out)
	}
	out, _, _ = runCLI(t, "online", "--json", "-t", "offline")
	if rs := ndjson(t, out); len(rs) != 1 || rs["delta"]["online"] != false {
		t.Fatalf("out %q", out)
	}
}

func TestScreenshotCommand(t *testing.T) {
	startFleet(t)
	out := filepath.Join(t.TempDir(), "shot.png")
	if _, errOut, code := runCLI(t, "screenshot", "-q", "alpha", "-o", out); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if b, err := os.ReadFile(out); err != nil || !bytes.Equal(b, testpeer.ScreenshotPNG()) {
		t.Fatalf("%d bytes, %v", len(b), err)
	}
	// Several devices: dir/<device>.png, the offline one reported.
	dir := filepath.Join(t.TempDir(), "shots")
	stdout, _, code := runCLI(t, "screenshot", "-q", "-t", "alpha", "-t", "beta", "-t", "delta", "-o", dir)
	if code != exitFleetUnreachable || !strings.Contains(stdout, "[delta] rdcli: the device is offline") {
		t.Fatalf("code %d, out %q", code, stdout)
	}
	for _, name := range []string{"alpha", "beta"} {
		if b, err := os.ReadFile(filepath.Join(dir, name+".png")); err != nil || !bytes.Equal(b, testpeer.ScreenshotPNG()) {
			t.Fatalf("%s: %d bytes, %v", name, len(b), err)
		}
	}
	if _, _, code = runCLI(t, "screenshot", "-t", "alpha", "-o", out); code != 2 {
		t.Fatalf("-o a file with -t: code %d", code)
	}
}

func TestFleetRetryAndRerun(t *testing.T) {
	srv := startFleet(t)

	// delta comes online while the run waits to try it again.
	go func() { time.Sleep(300 * time.Millisecond); srv.SetOnline("444", true) }()
	out, errOut, code := runCLI(t, "shell", "--json", "--retry", "2", "--retry-delay", "1s", "-t", "alpha", "-t", "delta", "-c", "echo hi")
	rs := ndjson(t, out)
	if code != 0 || rs["delta"]["status"] != "ok" || rs["delta"]["attempts"] != 2.0 || rs["alpha"]["attempts"] != nil {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}

	// A report with delta offline: --rerun runs only delta.
	srv.SetOnline("444", false)
	out, _, code = runCLI(t, "shell", "--json", "-t", "alpha", "-t", "delta", "-t", "beta", "-c", "code 4")
	if code != exitFleetUnreachable {
		t.Fatalf("code %d, out %q", code, out)
	}
	report := filepath.Join(t.TempDir(), "report.ndjson")
	os.WriteFile(report, []byte(out+"\nnot json\n"), 0o644)
	srv.SetOnline("444", true)
	out, _, code = runCLI(t, "shell", "-q", "--rerun", report, "-c", "echo again")
	if code != 0 || out != "[delta] again\n" {
		t.Fatalf("rerun: code %d, out %q", code, out)
	}

	// Nothing left to do is no error; a file without results is.
	done := filepath.Join(t.TempDir(), "done.ndjson")
	os.WriteFile(done, []byte(`{"device":"123456789","alias":"alpha","status":"ok","duration_s":0.1}`+"\n"), 0o644)
	if _, errOut, code = runCLI(t, "shell", "--rerun", done, "-c", "x"); code != 0 {
		t.Fatalf("nothing to rerun: code %d, %q", code, errOut)
	}
	if _, _, code = runCLI(t, "shell", "--rerun", report+".missing", "-c", "x"); code != 1 {
		t.Fatalf("missing report: code %d", code)
	}
	os.WriteFile(done, []byte("hello\n"), 0o644)
	if _, _, code = runCLI(t, "shell", "--rerun", done, "-c", "x"); code != 2 {
		t.Fatalf("not a report: code %d", code)
	}
}

func TestFleetCommandsPerOSAndScripts(t *testing.T) {
	startFleet(t)
	// The fake devices are Linux: --posix wins over -c.
	out, errOut, code := runCLI(t, "shell", "-q", "-t", "alpha", "--posix", "echo px", "-c", "echo def")
	if code != 0 || out != "[alpha] px\n" {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	out, _, code = runCLI(t, "shell", "--json", "-t", "alpha", "--windows", "echo w")
	rs := ndjson(t, out)
	if code != exitFleetUnreachable || rs["alpha"]["status"] != "unsupported" || !strings.Contains(rs["alpha"]["error"].(string), "--posix") {
		t.Fatalf("code %d, out %q", code, out)
	}
	// A script file with Windows line ends.
	script := filepath.Join(t.TempDir(), "s.sh")
	os.WriteFile(script, []byte("\xef\xbb\xbfecho one two\r\n"), 0o644) // the fake shell runs one line
	out, errOut, code = runCLI(t, "shell", "-q", "-t", "alpha", "--script", script)
	if code != 0 || out != "[alpha] one two\n" {
		t.Fatalf("script: code %d, out %q, err %q", code, out, errOut)
	}
	for _, args := range [][]string{
		{"shell", "-t", "alpha", "-c", "x", "--script", script},   // both
		{"shell", testDevice, "--windows", "x"},                   // per OS, one device
		{"shell", "-t", "alpha", "--script", script + ".missing"}, // no file: exit 1
		{"shell", "-T", "-", "--script", "-"},                     // stdin twice
		{"shell", "-t", "alpha", "--out-dir", t.TempDir(), "--group-output", "-c", "x"},
	} {
		want := 2
		if strings.HasSuffix(args[len(args)-1], ".missing") {
			want = 1
		}
		if _, _, code = runCLI(t, args...); code != want {
			t.Fatalf("%v: code %d, want %d", args, code, want)
		}
	}
}

func TestFleetOutDir(t *testing.T) {
	startFleet(t)
	dir := filepath.Join(t.TempDir(), "out")
	out, errOut, code := runCLI(t, "shell", "-t", "alpha", "-t", "beta", "-t", "delta", "--out-dir", dir, "-c", "echo out")
	if code != exitFleetUnreachable || strings.Contains(out, "[alpha] out") || !strings.Contains(out, "[delta] rdcli: the device is offline") ||
		!strings.Contains(errOut, "summary.ndjson in "+dir) {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
	for _, name := range []string{"alpha", "beta"} {
		if b, err := os.ReadFile(filepath.Join(dir, name+".txt")); err != nil || string(b) != "out\n" {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "delta.txt")); err == nil {
		t.Fatal("a file for the offline device")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "summary.ndjson"))
	rs := ndjson(t, string(b))
	if len(rs) != 3 || rs["alpha"]["output"] != nil || rs["alpha"]["output_file"] != filepath.Join(dir, "alpha.txt") || rs["delta"]["status"] != "offline" {
		t.Fatalf("summary %s", b)
	}
	// --json with --out-dir: the output stays in the files.
	out, _, _ = runCLI(t, "shell", "--json", "-t", "alpha", "--out-dir", filepath.Join(dir, "json"), "-c", "echo again")
	if rs = ndjson(t, out); rs["alpha"]["output"] != nil || rs["alpha"]["output_file"] == nil {
		t.Fatalf("json %q", out)
	}
	// The summary can be fed to --rerun.
	if out, _, code = runCLI(t, "shell", "-q", "--rerun", filepath.Join(dir, "summary.ndjson"), "-c", "echo x"); code != exitFleetUnreachable || !strings.Contains(out, "[delta]") || strings.Contains(out, "alpha") {
		t.Fatalf("rerun from summary: code %d, out %q", code, out)
	}
}
