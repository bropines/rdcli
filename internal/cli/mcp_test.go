package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/testpeer"
)

const testDevice = "123456789"

type mcpEnv struct {
	t   *testing.T
	srv *testpeer.Server
	ms  *mcpServer
	cs  *mcp.ClientSession
	cfg string
}

func defaultLimits() mcpLimits {
	return mcpLimits{maxOutput: 64 << 10, maxRead: 1 << 20, maxWrite: 1 << 20, maxTransfer: 4 << 20,
		execTimeout: 10 * time.Second, maxExecTimeout: time.Minute, idle: time.Minute, maxForwards: 2, maxShells: 2, shellIdle: time.Minute}
}

// startMCP runs a fake device and rdcli mcp with an in-memory client.
// peers is extra config (aliases, remembered hashes).
func startMCP(t *testing.T, po testpeer.Options, allow []string, lim mcpLimits, peers map[string]*config.Peer) *mcpEnv {
	t.Helper()
	if po.Password == "" {
		po.Password = "pw"
	}
	srv := testpeer.Start(t, po)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("RDCLI_CONFIG", cfgPath)
	t.Setenv("RDCLI_PASSWORD", po.Password)
	for _, k := range []string{"RDCLI_ID_SERVER", "RDCLI_RELAY", "RDCLI_KEY", "RDCLI_TOKEN"} {
		t.Setenv(k, "")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key}
	cfg.DefaultServer = "test"
	for id, p := range peers {
		cfg.Peers[id] = p
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	pol, err := parseAllow(allow, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ms := newMCPServer(ctx, connFlags{quiet: true}, pol, lim)
	if !testing.Verbose() {
		ms.logw = io.Discard
	}
	st, ct := mcp.NewInMemoryTransports()
	ss, err := ms.server().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cs.Close()
		ss.Close()
		ms.close()
		cancel()
	})
	return &mcpEnv{t: t, srv: srv, ms: ms, cs: cs, cfg: cfgPath}
}

func (e *mcpEnv) tools() []string {
	e.t.Helper()
	res, err := e.cs.ListTools(context.Background(), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	return names
}

// call runs a tool; isErr is the tool's error flag, text its text content.
func (e *mcpEnv) call(name string, args map[string]any, out any) (text string, isErr bool) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := e.cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		e.t.Fatalf("%s: %v", name, err)
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	if out != nil && !res.IsError {
		b, _ := json.Marshal(res.StructuredContent)
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatalf("%s: %v in %s", name, err, b)
		}
	}
	return text, res.IsError
}

// mustCall fails the test on a tool error.
func (e *mcpEnv) mustCall(name string, args map[string]any, out any) string {
	e.t.Helper()
	text, isErr := e.call(name, args, out)
	if isErr {
		e.t.Fatalf("%s(%v): %s", name, args, text)
	}
	return text
}

// mustFail expects a tool error containing want.
func (e *mcpEnv) mustFail(name string, args map[string]any, want string) {
	e.t.Helper()
	text, isErr := e.call(name, args, nil)
	if !isErr || !strings.Contains(text, want) {
		e.t.Fatalf("%s(%v): error %v %q, want an error with %q", name, args, isErr, text, want)
	}
}

func TestMCPToolsFollowPolicy(t *testing.T) {
	readOnly := []string{"device_info", "devices", "list_dir", "read_file", "servers"}
	e := startMCP(t, testpeer.Options{}, []string{testDevice}, defaultLimits(), nil)
	if got := e.tools(); !slices.Equal(got, readOnly) {
		t.Fatalf("read-only tools %v", got)
	}
	e = startMCP(t, testpeer.Options{}, nil, defaultLimits(), nil)
	if got := e.tools(); !slices.Equal(got, readOnly) {
		t.Fatalf("tools with nothing allowed %v", got)
	}
	e = startMCP(t, testpeer.Options{}, []string{testDevice + "=exec", "555=write,forward"}, defaultLimits(), nil)
	want := []string{"device_info", "devices", "exec", "forward_close", "forward_list", "forward_open", "list_dir", "mkdir", "read_file", "servers",
		"shell_close", "shell_exec", "shell_list", "shell_open", "shell_read", "shell_send", "write_file"}
	if got := e.tools(); !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
	lim := defaultLimits()
	lim.localRoot = t.TempDir()
	e = startMCP(t, testpeer.Options{}, []string{testDevice}, lim, nil)
	if got := e.tools(); !slices.Contains(got, "download") || slices.Contains(got, "upload") {
		t.Fatalf("tools with a local root, read-only: %v", got)
	}
	// No tool takes a password.
	res, _ := e.cs.ListTools(context.Background(), nil)
	for _, tl := range res.Tools {
		b, _ := json.Marshal(tl.InputSchema)
		if strings.Contains(strings.ToLower(string(b)), "password") {
			t.Fatalf("%s takes a password: %s", tl.Name, b)
		}
	}
}

func TestMCPRefusals(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice, "555=exec,write,forward"}, defaultLimits(), nil)
	e.mustFail("list_dir", map[string]any{"device": "987654321"}, "not allowed")
	e.mustFail("list_dir", map[string]any{"device": 987654321}, "not allowed")
	e.mustFail("list_dir", map[string]any{"device": 1.5}, "device")
	e.mustFail("exec", map[string]any{"device": testDevice, "command": "echo hi"}, "--allow "+testDevice+"=exec")
	e.mustFail("write_file", map[string]any{"device": testDevice, "path": "x", "content": "y"}, "--allow "+testDevice+"=write")
	e.mustFail("mkdir", map[string]any{"device": testDevice, "path": "x"}, "write is not allowed")
	e.mustFail("forward_open", map[string]any{"device": testDevice, "target": "localhost:22"}, "forward is not allowed")
	e.mustFail("exec", map[string]any{"device": "555"}, "command")
	if e.srv.Logins != 0 {
		t.Fatalf("%d logins for refused calls", e.srv.Logins)
	}
}

func TestMCPExecReusesSession(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{"box=exec"}, defaultLimits(), map[string]*config.Peer{testDevice: {Alias: "box"}})
	var out execOut
	e.mustCall("exec", map[string]any{"device": "box", "command": "echo hello world"}, &out)
	if out.Output != "hello world\n" || out.ExitCode == nil || *out.ExitCode != 0 || out.Screen {
		t.Fatalf("echo: %+v", out)
	}
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": 123456789, "command": "code 5"}, &out) // an ID as a number
	if out.ExitCode == nil || *out.ExitCode != 5 {
		t.Fatalf("code 5: %+v", out)
	}
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "color"}, &out)
	if out.Output != "red plain\n" {
		t.Fatalf("color: %q", out.Output)
	}
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "it's quoted"}, &out)
	if out.ExitCode == nil || *out.ExitCode != 127 || !strings.Contains(out.Output, "it's: command not found") {
		t.Fatalf("not found: %+v", out)
	}
	if e.srv.Logins != 1 {
		t.Fatalf("%d logins for 4 commands, want 1", e.srv.Logins)
	}
	if got := e.srv.Commands; len(got) != 4 || got[3] != "it's quoted" {
		t.Fatalf("commands on the device: %q", got)
	}
}

func TestMCPExecTimeoutAndLimits(t *testing.T) {
	lim := defaultLimits()
	lim.maxOutput = 1000
	e := startMCP(t, testpeer.Options{}, []string{testDevice + "=exec"}, lim, nil)
	var out execOut
	start := time.Now()
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "sleep", "timeout_seconds": 1}, &out)
	if !out.TimedOut || out.ExitCode != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("sleep: %+v after %s", out, time.Since(start))
	}
	e.mustFail("exec", map[string]any{"device": testDevice, "command": "echo", "timeout_seconds": 3600}, "--max-exec-timeout")
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "big 100000"}, &out)
	if !out.Truncated || len(out.Output) > 1100 || out.OutputBytes < 100000 || !strings.Contains(out.Output, "bytes left out") {
		t.Fatalf("big: truncated %v, %d bytes kept of %d", out.Truncated, len(out.Output), out.OutputBytes)
	}
	// The session survives the timeout.
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "echo after"}, &out)
	if out.Output != "after\n" {
		t.Fatalf("after a timeout: %+v", out)
	}
}

func TestMCPExecWindows(t *testing.T) {
	// Windows devices run exec in a PowerShell session, with an exit code.
	e := startMCP(t, testpeer.Options{Platform: "Windows"}, []string{testDevice + "=exec"}, defaultLimits(), nil)
	var out execOut
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "echo hi"}, &out)
	if out.Output != "hi\n" || out.Screen || out.ExitCode == nil || *out.ExitCode != 0 || out.Note != "" {
		t.Fatalf("windows: %+v", out)
	}
	out = execOut{}
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "code 4"}, &out)
	if out.ExitCode == nil || *out.ExitCode != 4 {
		t.Fatalf("windows code: %+v", out)
	}
	if e.srv.Logins != 1 {
		t.Fatalf("%d logins", e.srv.Logins)
	}
	e.ms.mu.Lock()
	n := len(e.ms.shells)
	e.ms.mu.Unlock()
	if d, _ := e.ms.device(testDevice, capExec); n != 0 || d.shells != 0 {
		t.Fatalf("exec left shells open: %d, %d", n, d.shells)
	}
}

func TestMCPExecReconnectsDeadSession(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice + "=exec"}, defaultLimits(), nil)
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "echo one"}, nil)
	d, _ := e.ms.device(testDevice, capExec)
	tg, _ := d.target(context.Background())
	terms, err := e.ms.sessions().Terminals(context.Background(), tg.Target)
	if err != nil {
		t.Fatal(err)
	}
	terms.Close() // the link drops
	var out execOut
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "echo two"}, &out)
	if out.Output != "two\n" || e.srv.Logins != 2 {
		t.Fatalf("after reconnect: %+v, %d logins", out, e.srv.Logins)
	}
}

func TestMCPFiles(t *testing.T) {
	bin := string([]byte{0, 1, 2, 0xff})
	lim := defaultLimits()
	lim.maxRead = 4096
	e := startMCP(t, testpeer.Options{Files: map[string]string{
		"/home/alice/notes.txt":   "hello\n",
		"/home/alice/bin.dat":     bin,
		"/home/alice/big.txt":     strings.Repeat("y", 5000),
		"/home/alice/docs/a.md":   "# A",
		"/etc/hosts":              "127.0.0.1 localhost\n",
		"/home/alice/.hidden/cfg": "x",
	}}, []string{testDevice + "=write"}, lim, nil)

	var info deviceInfoOut
	e.mustCall("device_info", map[string]any{"device": testDevice}, &info)
	if info.Hostname != "box" || info.Home != "/home/alice" || info.Windows {
		t.Fatalf("info %+v", info)
	}
	var ls listDirOut
	e.mustCall("list_dir", map[string]any{"device": testDevice}, &ls)
	var names []string
	for _, en := range ls.Entries {
		names = append(names, en.Name+":"+en.Type)
	}
	if strings.Join(names, " ") != ".hidden:dir big.txt:file bin.dat:file docs:dir notes.txt:file" {
		t.Fatalf("home listing %v", names)
	}
	var rf readFileOut
	e.mustCall("read_file", map[string]any{"device": testDevice, "path": "/etc/hosts"}, &rf)
	if rf.Encoding != "text" || rf.Content != "127.0.0.1 localhost\n" {
		t.Fatalf("hosts %+v", rf)
	}
	rf = readFileOut{}
	e.mustCall("read_file", map[string]any{"device": testDevice, "path": "bin.dat"}, &rf)
	if b, _ := base64.StdEncoding.DecodeString(rf.Content); rf.Encoding != "base64" || string(b) != bin {
		t.Fatalf("bin %+v", rf)
	}
	e.mustFail("read_file", map[string]any{"device": testDevice, "path": "big.txt"}, "--max-read")
	e.mustFail("read_file", map[string]any{"device": testDevice, "path": "docs"}, "folder")
	e.mustFail("read_file", map[string]any{"device": testDevice, "path": "nope.txt"}, "no such file")

	e.mustCall("write_file", map[string]any{"device": testDevice, "path": "new/dir/out.txt", "content": "written"}, nil)
	if got, ok := e.srv.FS.File("/home/alice/new/dir/out.txt"); !ok || string(got) != "written" {
		t.Fatalf("written file %q %v", got, ok)
	}
	e.mustFail("write_file", map[string]any{"device": testDevice, "path": "notes.txt", "content": "x"}, "overwrite")
	e.mustCall("write_file", map[string]any{"device": testDevice, "path": "notes.txt", "content": base64.StdEncoding.EncodeToString([]byte{9, 9}), "encoding": "base64", "overwrite": true}, nil)
	if got, _ := e.srv.FS.File("/home/alice/notes.txt"); !bytes.Equal(got, []byte{9, 9}) {
		t.Fatalf("overwritten %q", got)
	}
	e.mustFail("write_file", map[string]any{"device": testDevice, "path": "x", "content": strings.Repeat("z", 2<<20)}, "--max-write")
	e.mustCall("mkdir", map[string]any{"device": testDevice, "path": "/srv/site"}, nil)
	if !e.srv.FS.Dir("/srv/site") {
		t.Fatal("mkdir")
	}
	if e.srv.Logins != 1 {
		t.Fatalf("%d logins, want 1 kept file session", e.srv.Logins)
	}
}

func TestMCPTransfers(t *testing.T) {
	lim := defaultLimits()
	lim.localRoot = t.TempDir()
	lim.maxTransfer = 100
	e := startMCP(t, testpeer.Options{Files: map[string]string{
		"/home/alice/site/index.html": "<h1>hi</h1>",
		"/home/alice/site/css/a.css":  "body{}",
		"/home/alice/huge.bin":        strings.Repeat("h", 500),
	}}, []string{testDevice + "=write"}, lim, nil)
	var tr transferOut
	e.mustCall("download", map[string]any{"device": testDevice, "remote_path": "site", "local_path": "backup", "recursive": true}, &tr)
	if b, err := os.ReadFile(filepath.Join(lim.localRoot, "backup", "css", "a.css")); err != nil || string(b) != "body{}" || tr.Files != 2 {
		t.Fatalf("download: %q %v %+v", b, err, tr)
	}
	e.mustFail("download", map[string]any{"device": testDevice, "remote_path": "site", "local_path": "x"}, "recursive")
	e.mustFail("download", map[string]any{"device": testDevice, "remote_path": "huge.bin", "local_path": "h.bin"}, "--max-transfer")
	e.mustFail("download", map[string]any{"device": testDevice, "remote_path": "site/index.html", "local_path": "../escape.html"}, "outside")
	e.mustFail("download", map[string]any{"device": testDevice, "remote_path": "site/index.html", "local_path": filepath.Join(filepath.Dir(lim.localRoot), "abs.html")}, "outside")

	os.WriteFile(filepath.Join(lim.localRoot, "up.txt"), []byte("uploaded"), 0o600)
	e.mustCall("upload", map[string]any{"device": testDevice, "local_path": "up.txt", "remote_path": "/tmp/up.txt"}, nil)
	if got, _ := e.srv.FS.File("/tmp/up.txt"); string(got) != "uploaded" {
		t.Fatalf("upload %q", got)
	}
	os.WriteFile(filepath.Join(lim.localRoot, "big.txt"), bytes.Repeat([]byte("b"), 200), 0o600)
	e.mustFail("upload", map[string]any{"device": testDevice, "local_path": "big.txt", "remote_path": "/tmp/"}, "--max-transfer")
}

func TestMCPForward(t *testing.T) {
	echo := testpeer.EchoServer(t)
	e := startMCP(t, testpeer.Options{Mux: true}, []string{testDevice + "=forward"}, defaultLimits(), nil)
	var f mcpForward
	e.mustCall("forward_open", map[string]any{"device": testDevice, "target": echo}, &f)
	if !strings.HasPrefix(f.Local, "127.0.0.1:") || f.Legacy || f.ID == "" {
		t.Fatalf("forward %+v", f)
	}
	c, err := net.DialTimeout("tcp", f.Local, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	c.Close()
	var list forwardListOut
	e.mustCall("forward_list", nil, &list)
	if len(list.Forwards) != 1 || list.Forwards[0].ID != f.ID {
		t.Fatalf("list %+v", list)
	}
	e.mustCall("forward_close", map[string]any{"id": f.ID}, nil)
	if c, err := net.DialTimeout("tcp", f.Local, time.Second); err == nil {
		c.Close()
		t.Fatal("the closed forward still accepts")
	}
	e.mustFail("forward_close", map[string]any{"id": f.ID}, "no forward")
	list = forwardListOut{}
	e.mustCall("forward_list", nil, &list)
	if len(list.Forwards) != 0 {
		t.Fatalf("list after close %+v", list)
	}
}

func TestMCPForwardRefusesLegacy(t *testing.T) {
	echo := testpeer.EchoServer(t)
	e := startMCP(t, testpeer.Options{Mux: false}, []string{testDevice + "=forward"}, defaultLimits(), nil)
	e.mustFail("forward_open", map[string]any{"device": testDevice, "target": echo}, "--allow-legacy-forward")
	lim := defaultLimits()
	lim.legacyForward = true
	e = startMCP(t, testpeer.Options{Mux: false}, []string{testDevice + "=forward"}, lim, nil)
	var f mcpForward
	e.mustCall("forward_open", map[string]any{"device": testDevice, "target": echo}, &f)
	if !f.Legacy {
		t.Fatalf("legacy forward %+v", f)
	}
}

func TestMCPNoSecrets(t *testing.T) {
	hash := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	e := startMCP(t, testpeer.Options{}, []string{"box"}, defaultLimits(), map[string]*config.Peer{testDevice: {Alias: "box", Hash: hash}, "222": {Alias: "other"}})
	var devs devicesOut
	text := e.mustCall("devices", nil, &devs)
	if strings.Contains(text, hash) {
		t.Fatal("the remembered hash is in the devices output")
	}
	if len(devs.Devices) != 1 || devs.Devices[0].ID != testDevice || !devs.Devices[0].Password || devs.Devices[0].Alias != "box" {
		t.Fatalf("devices %+v (only allowed ones, no hash)", devs)
	}
	var srvs serversOut
	text = e.mustCall("servers", nil, &srvs)
	if len(srvs.Servers) != 1 || strings.Contains(text, e.srv.Key) {
		t.Fatalf("servers %s", text)
	}
}

func TestMCPNoPassword(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice}, defaultLimits(), nil)
	t.Setenv("RDCLI_PASSWORD", "")
	e.mustFail("list_dir", map[string]any{"device": testDevice}, "RDCLI_PASSWORD")
	t.Setenv("RDCLI_PASSWORD", "wrong")
	e2 := startMCP(t, testpeer.Options{Password: "right"}, []string{testDevice}, defaultLimits(), nil)
	t.Setenv("RDCLI_PASSWORD", "wrong")
	e2.mustFail("list_dir", map[string]any{"device": testDevice}, "wrong password")
}

func TestParseAllow(t *testing.T) {
	cfg := &config.Config{Peers: map[string]*config.Peer{"111222333": {Alias: "office"}}}
	p, err := parseAllow([]string{"office=exec,write", "444 555 666", "*=read;777=all"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.caps("111222333").list(); !slices.Equal(got, []string{"read", "exec", "write"}) {
		t.Fatalf("office %v", got)
	}
	if p.devices["444555666"] == nil {
		t.Fatalf("an id with spaces: %v", p.describe())
	}
	if got := p.caps("777").list(); !slices.Equal(got, []string{"read", "exec", "write", "forward", "screen"}) {
		t.Fatalf("777 %v", got)
	}
	if got := p.caps("999").list(); !slices.Equal(got, []string{"read"}) {
		t.Fatalf("* %v", got)
	}
	if err := p.check("999", capExec); err == nil {
		t.Fatal("exec allowed by *=read")
	}
	if _, err := parseAllow([]string{"x=root"}, cfg); err == nil {
		t.Fatal("unknown capability accepted")
	}
	if _, err := parseAllow([]string{"=exec"}, cfg); err == nil {
		t.Fatal("no device accepted")
	}
	empty, _ := parseAllow(nil, cfg)
	if !empty.empty() || empty.check("111222333", capRead) == nil {
		t.Fatal("empty policy allows")
	}
}

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]int64{"512": 512, "4k": 4096, "10M": 10 << 20, "1GiB": 1 << 30, "2MB": 2 << 20} {
		if got, err := parseByteSize(in); err != nil || got != want {
			t.Errorf("%s: %d %v, want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "x", "-1", "0"} {
		if _, err := parseByteSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWithinRoot(t *testing.T) {
	root, err := localRootDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if p, err := withinRoot(root, "a/b.txt"); err != nil || p != filepath.Join(root, "a", "b.txt") {
		t.Fatalf("a/b.txt: %s %v", p, err)
	}
	for _, bad := range []string{"../x", "a/../../x", filepath.Join(filepath.Dir(root), "x"), ""} {
		if _, err := withinRoot(root, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err == nil {
		if _, err := withinRoot(root, "link/x"); err == nil {
			t.Error("a link out of the root is followed")
		}
	}
}

// TestMain lets a test run this binary as rdcli (RDCLI_TEST_MAIN=1), for
// a real stdio MCP server.
func TestMain(m *testing.M) {
	if os.Getenv("RDCLI_TEST_MAIN") == "1" {
		os.Exit(Main(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func TestMCPStdio(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "s3cret-stdio", Files: map[string]string{"/home/alice/a.txt": "stdio"}})
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("RDCLI_CONFIG", cfgPath)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key}
	cfg.DefaultServer = "test"
	cfg.Peers[testDevice] = &config.Peer{Alias: "box"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "mcp", "--allow", "box=exec", "--exec-timeout", "5s")
	cmd.Env = append(os.Environ(), "RDCLI_TEST_MAIN=1", "RDCLI_PASSWORD=s3cret-stdio", "RDCLI_CONFIG="+cfgPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	init := cs.InitializeResult()
	if init.ServerInfo.Name != "rdcli" || !strings.Contains(init.Instructions, "RustDesk") {
		t.Fatalf("initialize: %+v", init)
	}
	e := &mcpEnv{t: t, srv: srv, cs: cs}
	if got := e.tools(); !slices.Contains(got, "exec") || slices.Contains(got, "write_file") {
		t.Fatalf("tools %v", got)
	}
	var out execOut
	e.mustCall("exec", map[string]any{"device": "box", "command": "echo over stdio"}, &out)
	if out.Output != "over stdio\n" || out.ExitCode == nil || *out.ExitCode != 0 {
		t.Fatalf("exec %+v", out)
	}
	var rf readFileOut
	e.mustCall("read_file", map[string]any{"device": "box", "path": "a.txt"}, &rf)
	if rf.Content != "stdio" {
		t.Fatalf("read_file %+v", rf)
	}
	e.mustFail("exec", map[string]any{"device": "999", "command": "id"}, "not allowed")
	if err := cs.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	if !strings.Contains(stderr.String(), `exec 123456789 (timeout 5s): "echo over stdio"`) {
		t.Fatalf("audit log on stderr: %s", stderr.String())
	}
	if strings.Contains(stderr.String(), "s3cret") {
		t.Fatalf("the password is in the log: %s", stderr.String())
	}
}

func openShell(t *testing.T, e *mcpEnv) shellInfo {
	t.Helper()
	var info shellInfo
	e.mustCall("shell_open", map[string]any{"device": testDevice}, &info)
	return info
}

func shellRun(t *testing.T, e *mcpEnv, tool string, args map[string]any) shellOut {
	t.Helper()
	var out shellOut
	e.mustCall(tool, args, &out)
	return out
}

func wantCode(t *testing.T, what string, out shellOut, output string, code int) {
	t.Helper()
	if out.Output != output || out.ExitCode == nil || *out.ExitCode != code || out.Running || out.Ended {
		t.Fatalf("%s: %+v (exit %v), want %q exit %d", what, out, out.ExitCode, output, code)
	}
}

func TestMCPShellKeepsState(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice + "=exec"}, defaultLimits(), nil)
	info := openShell(t, e)
	if info.Session != "sh-1" || info.Shell != "posix" || info.Cwd != "/home/alice" {
		t.Fatalf("shell_open: %+v", info)
	}
	ex := func(cmd string) shellOut {
		return shellRun(t, e, "shell_exec", map[string]any{"session": info.Session, "command": cmd})
	}
	wantCode(t, "cd", ex("cd /tmp"), "", 0)
	wantCode(t, "pwd", ex("pwd"), "/tmp\n", 0)
	wantCode(t, "set", ex("set A=it's 1"), "", 0)
	wantCode(t, "get", ex("get A"), "it's 1\n", 0)
	wantCode(t, "code", ex("code 3"), "", 3)
	wantCode(t, "not found", ex("nope"), "nope: command not found\n", 127)
	wantCode(t, "cd fails", ex("cd missing; pwd"), "cd: missing: No such file or directory\n/tmp\n", 0)
	wantCode(t, "big", ex("big 5000"), strings.Repeat("x", 5000)+"\n", 0)
	// One-shot exec shares the connection and keeps out of the shell.
	var eo execOut
	e.mustCall("exec", map[string]any{"device": testDevice, "command": "echo one-shot"}, &eo)
	if eo.Output != "one-shot\n" {
		t.Fatalf("exec next to a shell: %+v", eo)
	}
	wantCode(t, "pwd after exec", ex("pwd"), "/tmp\n", 0)
	if e.srv.Logins != 1 {
		t.Fatalf("%d logins", e.srv.Logins)
	}
	// The idle janitor leaves a device with an open shell alone.
	e.ms.sessions().CloseIdle(0)
	wantCode(t, "after janitor", ex("pwd"), "/tmp\n", 0)

	var list shellListOut
	e.mustCall("shell_list", nil, &list)
	if len(list.Sessions) != 1 || list.Sessions[0].Session != "sh-1" || list.Sessions[0].Device != testDevice {
		t.Fatalf("shell_list: %+v", list)
	}
	var closed shellCloseOut
	e.mustCall("shell_close", map[string]any{"session": "sh-1"}, &closed)
	if !closed.Closed {
		t.Fatal("shell_close")
	}
	e.mustFail("shell_exec", map[string]any{"session": "sh-1", "command": "pwd"}, "no shell session")
	e.mustFail("shell_close", map[string]any{"session": "sh-9"}, "no shell session")
}

func TestMCPShellTimeoutReadSend(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice + "=exec"}, defaultLimits(), nil)
	sid := openShell(t, e).Session
	out := shellRun(t, e, "shell_exec", map[string]any{"session": sid, "command": "slow 1500", "timeout_seconds": 1})
	if !out.Running || out.ExitCode != nil || out.Output != "started\n" {
		t.Fatalf("slow: %+v", out)
	}
	e.mustFail("shell_exec", map[string]any{"session": sid, "command": "pwd"}, "shell_read")
	wantCode(t, "read", shellRun(t, e, "shell_read", map[string]any{"session": sid, "wait_seconds": 5}), "finished\n", 0)

	out = shellRun(t, e, "shell_exec", map[string]any{"session": sid, "command": "sleep", "timeout_seconds": 1})
	if !out.Running {
		t.Fatalf("sleep: %+v", out)
	}
	out = shellRun(t, e, "shell_send", map[string]any{"session": sid, "input": "\u0003", "wait_seconds": 1})
	if out.Running || !strings.Contains(out.Output, "^C") {
		t.Fatalf("Ctrl+C: %+v", out)
	}
	wantCode(t, "after Ctrl+C", shellRun(t, e, "shell_exec", map[string]any{"session": sid, "command": "echo ok"}), "ok\n", 0)
	e.mustFail("shell_exec", map[string]any{"session": sid, "command": "x", "timeout_seconds": 3600}, "--max-exec-timeout")

	// The shell exits: the session is dropped.
	out = shellRun(t, e, "shell_send", map[string]any{"session": sid, "input": "exit\n", "wait_seconds": 1})
	if !out.Ended {
		t.Fatalf("exit: %+v", out)
	}
	var list shellListOut
	e.mustCall("shell_list", nil, &list)
	if len(list.Sessions) != 0 {
		t.Fatalf("after exit: %+v", list)
	}
}

func TestMCPShellWindows(t *testing.T) {
	e := startMCP(t, testpeer.Options{Platform: "Windows"}, []string{testDevice + "=exec"}, defaultLimits(), nil)
	info := openShell(t, e)
	if info.Shell != "powershell" || info.Cwd != `C:\Users\alice` {
		t.Fatalf("shell_open: %+v", info)
	}
	ex := func(cmd string) shellOut {
		return shellRun(t, e, "shell_exec", map[string]any{"session": info.Session, "command": cmd})
	}
	wantCode(t, "cd", ex(`cd D:\work; pwd`), "D:\\work\n", 0)
	wantCode(t, "pwd", ex("pwd"), "D:\\work\n", 0)
	wantCode(t, "code", ex("code 2"), "", 2)
}

func TestMCPShellLimits(t *testing.T) {
	lim := defaultLimits()
	lim.shellIdle = 50 * time.Millisecond
	e := startMCP(t, testpeer.Options{Devices: []string{"222"}}, []string{testDevice + "=exec", "555", "222=exec"}, lim, nil)
	e.mustFail("shell_open", map[string]any{"device": "555"}, "--allow 555=exec")
	openShell(t, e)
	openShell(t, e)
	e.mustFail("shell_open", map[string]any{"device": testDevice}, "--max-shells")
	// The limit is per device.
	e.mustCall("shell_open", map[string]any{"device": "222"}, nil)
	time.Sleep(100 * time.Millisecond)
	e.ms.closeIdleShells()
	var list shellListOut
	e.mustCall("shell_list", nil, &list)
	if len(list.Sessions) != 0 {
		t.Fatalf("idle shells left: %+v", list)
	}
	if d, _ := e.ms.device(testDevice, capExec); d.shells != 0 {
		t.Fatalf("device counts %d shells", d.shells)
	}
}

func TestHomeRelative(t *testing.T) {
	for _, c := range []struct {
		in   string
		win  bool
		want string
	}{
		{"", false, ""}, {"a.txt", false, "~/a.txt"}, {"./x/y", false, "~/x/y"}, {".", false, "~"},
		{"/etc/hosts", false, "/etc/hosts"}, {"~/x", false, "~/x"}, {`C:x`, false, "~/C:x"},
		{"a.txt", true, `~\a.txt`}, {"x/y", true, `~\x\y`}, {`.\x`, true, `~\x`}, {`C:\x`, true, `C:\x`},
		{`\srv\share`, true, `\srv\share`}, {"/", true, "/"}, {`~\x`, true, `~\x`},
	} {
		if got := homeRelative(c.in, c.win); got != c.want {
			t.Errorf("homeRelative(%q, %v) = %q, want %q", c.in, c.win, got, c.want)
		}
	}
}

func TestMCPScreenshot(t *testing.T) {
	e := startMCP(t, testpeer.Options{}, []string{testDevice + "=screen", "555"}, defaultLimits(), nil)
	if got := e.tools(); !slices.Contains(got, "screenshot") || slices.Contains(got, "exec") {
		t.Fatalf("tools %v", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := e.cs.CallTool(ctx, &mcp.CallToolParams{Name: "screenshot", Arguments: map[string]any{"device": testDevice}})
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	img, ok := res.Content[0].(*mcp.ImageContent)
	if !ok || img.MIMEType != "image/png" || !bytes.Equal(img.Data, testpeer.ScreenshotPNG()) {
		t.Fatalf("content %#v", res.Content[0])
	}
	var out screenshotOut
	b, _ := json.Marshal(res.StructuredContent)
	if json.Unmarshal(b, &out); out.Bytes != len(testpeer.ScreenshotPNG()) || out.Format != "png" {
		t.Fatalf("structured %s", b)
	}
	e.mustFail("screenshot", map[string]any{"device": "555"}, "--allow 555=screen")
	e.mustFail("screenshot", map[string]any{"device": testDevice, "display": -2}, "bad display")
	// read does not include screen; all does.
	if e := startMCP(t, testpeer.Options{}, []string{testDevice}, defaultLimits(), nil); slices.Contains(e.tools(), "screenshot") {
		t.Fatal("screenshot offered without screen")
	}
	if e := startMCP(t, testpeer.Options{}, []string{"*=all"}, defaultLimits(), nil); !slices.Contains(e.tools(), "screenshot") {
		t.Fatal("all does not include screen")
	}
}
