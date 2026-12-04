package rdclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/term"
	"github.com/bropines/rdcli/pkg/testpeer"
)

func setup(t *testing.T, o testpeer.Options) (*testpeer.Server, *config.Store) {
	t.Helper()
	if o.Password == "" {
		o.Password = "pw"
	}
	srv := testpeer.Start(t, o)
	st, err := config.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.Update(func(c *config.Config) error {
		c.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key}
		c.DefaultServer = "test"
		c.Peers["123456789"] = &config.Peer{Alias: "box"}
		return nil
	})
	return srv, st
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

type rejecter struct {
	rdclient.SecretSource
	mu  sync.Mutex
	ids []string
}

func (r *rejecter) Rejected(t *rdclient.Target, _ rdclient.Secret) {
	r.mu.Lock()
	r.ids = append(r.ids, t.ID)
	r.mu.Unlock()
}

func TestDialRemembersAndForgets(t *testing.T) {
	srv, st := setup(t, testpeer.Options{})
	c := &rdclient.Client{Config: st, Secrets: rdclient.StaticPassword("pw"), RememberHashes: true}
	tg, err := c.Resolve("box", nil)
	if err != nil || tg.ID != "123456789" || tg.Alias != "box" || tg.Server != "test" {
		t.Fatalf("resolve: %+v %v", tg, err)
	}
	terms, err := c.Terminals(ctx(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	cp := caps.FromPeerInfo(terms.PeerInfo(), pb.ConnType_TERMINAL)
	terms.Close()
	if cp.OS != caps.OSLinux || cp.Of(caps.Terminal) != caps.Supported || cp.Of(caps.ForwardMux) != caps.Unsupported {
		t.Fatalf("capabilities %+v", cp)
	}
	h := st.Get().RememberedHash("123456789")
	if len(h) != 32 {
		t.Fatalf("hash not remembered: %v", h)
	}
	// A client with no password logs in with the remembered hash.
	c2 := &rdclient.Client{Config: st}
	tg2, _ := c2.Resolve("123 456 789", nil)
	f, err := c2.Files(ctx(t), tg2)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	// A hash that no longer works is forgotten, and a Rejecter hears of it.
	st.Remember("123456789", "test", make([]byte, 32))
	rj := &rejecter{SecretSource: rdclient.DefaultSecrets(st, nil)}
	c3 := &rdclient.Client{Config: st, Secrets: rj}
	tg3, _ := c3.Resolve("box", nil)
	_, err = c3.Dial(ctx(t), tg3, rdclient.FileTransfer())
	if rdclient.Classify(err) != rdclient.StatusAuthFailed {
		t.Fatalf("wrong hash: %v (%s)", err, rdclient.Classify(err))
	}
	if st.Get().RememberedHash("123456789") != nil || len(rj.ids) != 1 {
		t.Fatalf("hash kept (%v) or Rejecter not called (%v)", st.Get().RememberedHash("123456789"), rj.ids)
	}
	if srv.Logins != 2 {
		t.Fatalf("%d logins", srv.Logins)
	}
}

func TestParallelLoginsKeepAllHashes(t *testing.T) {
	var ids []string
	for i := range 6 {
		ids = append(ids, fmt.Sprint(200000000+i))
	}
	_, st := setup(t, testpeer.Options{Devices: ids})
	c := &rdclient.Client{Config: st, Secrets: rdclient.StaticPassword("pw"), RememberHashes: true}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tg, err := c.Resolve(id, nil)
			if err != nil {
				t.Error(err)
				return
			}
			s, err := c.Dial(ctx(t), tg, rdclient.FileTransfer())
			if err != nil {
				t.Error(err)
				return
			}
			s.Close("")
		}()
	}
	wg.Wait()
	cfg := st.Get()
	for _, id := range ids {
		if cfg.RememberedHash(id) == nil {
			t.Fatalf("%s: hash lost", id)
		}
	}
	if cfg.Peers["123456789"].Alias != "box" {
		t.Fatal("alias lost")
	}
}

func TestClassifyAndOnline(t *testing.T) {
	_, st := setup(t, testpeer.Options{Devices: []string{"222"}, OfflineIDs: []string{"333"}})
	c := &rdclient.Client{Config: st, Secrets: rdclient.StaticPassword("wrong")}
	dial := func(id string) error {
		tg, err := c.Resolve(id, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Dial(ctx(t), tg, rdclient.FileTransfer())
		return err
	}
	for id, want := range map[string]rdclient.Status{"333": rdclient.StatusOffline, "444": rdclient.StatusOffline, "222": rdclient.StatusAuthFailed} {
		if got := rdclient.Classify(dial(id)); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	cctx, cancel := context.WithCancel(ctx(t))
	cancel()
	tg, _ := c.Resolve("222", nil)
	if _, err := c.Dial(cctx, tg, rdclient.FileTransfer()); rdclient.Classify(err) != rdclient.StatusCancelled {
		t.Errorf("cancelled: %v (%s)", err, rdclient.Classify(err))
	}
	if rdclient.Classify(errors.New("x")) != rdclient.StatusError || rdclient.Classify(nil) != rdclient.StatusOK {
		t.Error("plain errors")
	}
	if rdclient.Classify(&peer.Error{Code: peer.CodePermissionDenied}) != rdclient.StatusDenied {
		t.Error("denied")
	}
	var ts []*rdclient.Target
	for _, id := range []string{"box", "222", "333", "444"} {
		tg, _ := c.Resolve(id, nil)
		ts = append(ts, tg)
	}
	on, err := c.Online(ctx(t), ts)
	if err != nil || !on["123456789"] || !on["222"] || on["333"] || on["444"] {
		t.Fatalf("online %v %v", on, err)
	}
}

func TestResolveErrors(t *testing.T) {
	c := &rdclient.Client{}
	if _, err := c.Resolve("1", nil); !errors.Is(err, rdclient.ErrNoServer) {
		t.Fatalf("no server: %v", err)
	}
	if _, err := c.Resolve("1", &rdclient.ResolveOptions{Override: rdclient.Override{IDServer: "x"}}); !errors.Is(err, rdclient.ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
}

func TestNewTargetAndRefusals(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", Denied: []pb.ConnType{pb.ConnType_TERMINAL}})
	tg, err := rdclient.NewTarget("123 456 789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	if err != nil || tg.ID != "123456789" {
		t.Fatalf("NewTarget: %+v %v", tg, err)
	}
	if _, err := rdclient.NewTarget("1", config.Server{IDServer: "x"}); !errors.Is(err, rdclient.ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	c := &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}

	// Files work without a config.
	fc, err := c.Files(ctx(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	fc.Close()

	// The terminal permission is off: unsupported, with the reason.
	_, err = c.Terminals(ctx(t), tg)
	var ue *caps.UnsupportedError
	if rdclient.Classify(err) != rdclient.StatusUnsupported || !errors.As(err, &ue) || ue.Reason != caps.ReasonPermissionOff || ue.Capability != caps.Terminal {
		t.Fatalf("permission off: %v (%s)", err, rdclient.Classify(err))
	}
	var pe *peer.Error
	if !errors.As(err, &pe) {
		t.Fatalf("the peer error is lost: %v", err)
	}
}

func TestApprovalStatuses(t *testing.T) {
	// No permanent password and nobody to wait for.
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", ClickOnly: true, ApproveAfter: time.Second})
	tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	c := &rdclient.Client{Secrets: rdclient.StaticPassword("pw"), NoApprovalWait: true}
	start := time.Now()
	if _, err := c.Files(ctx(t), tg); rdclient.Classify(err) != rdclient.StatusApprovalRequired || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("approval required: %v (%s) after %s", err, rdclient.Classify(err), time.Since(start))
	}
	// Waiting, the person accepts.
	c = &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}
	fc, err := c.Files(ctx(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	fc.Close()

	// The person refuses.
	srv = testpeer.Start(t, testpeer.Options{Password: "pw", ClickOnly: true, Decline: true})
	tg, _ = rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	if _, err := c.Files(ctx(t), tg); rdclient.Classify(err) != rdclient.StatusDeclined {
		t.Fatalf("declined: %v (%s)", err, rdclient.Classify(err))
	}
}

func TestSessionCapabilities(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw"})
	tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	c := &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}
	s, err := c.Dial(ctx(t), tg, rdclient.FileTransfer())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close("")
	cp := rdclient.SessionCapabilities(s, pb.ConnType_FILE_TRANSFER)
	if cp.Unattended != caps.Supported || cp.Of(caps.Terminal) != caps.Supported || cp.Username != "alice" {
		t.Fatalf("%+v", cp)
	}
}

// TestCancel: cancelling ctx ends a login, a command and a Windows command
// promptly.
func TestCancel(t *testing.T) {
	quick := func(name string, f func(ctx context.Context) error) {
		t.Helper()
		c, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		start := time.Now()
		err := f(c)
		if d := time.Since(start); d > 3*time.Second || err == nil {
			t.Fatalf("%s: %v after %s", name, err, d)
		}
		if st := rdclient.Classify(err); st != rdclient.StatusCancelled && st != rdclient.StatusTimeout {
			t.Fatalf("%s: %v (%s)", name, err, st)
		}
	}
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", ClickOnly: true, ApproveAfter: 20 * time.Second})
	tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	c := &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}
	quick("login", func(ctx context.Context) error { _, err := c.Files(ctx, tg); return err })

	for _, platform := range []string{"Linux", "Windows"} {
		srv := testpeer.Start(t, testpeer.Options{Password: "pw", Platform: platform})
		tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
		terms, err := c.Terminals(ctx(t), tg)
		if err != nil {
			t.Fatal(err)
		}
		quick(platform+" command", func(ctx context.Context) error {
			res, err := terms.Run(ctx, term.ExecOptions{Command: "sleep"})
			if err == nil && res.TimedOut {
				err = ctx.Err()
			}
			return err
		})
		terms.Close()
	}
}

func TestPool(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", Files: map[string]string{"/home/alice/a.txt": "a"}})
	tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	p := &rdclient.Pool{Client: &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}, Idle: -1}
	defer p.Close()
	logins := func(want int) {
		t.Helper()
		if srv.Logins != want {
			t.Fatalf("%d logins, want %d", srv.Logins, want)
		}
	}
	for _, cmd := range []string{"echo a", "code 3"} {
		if _, err := p.Run(ctx(t), tg, term.ExecOptions{Command: cmd}); err != nil {
			t.Fatal(err)
		}
	}
	logins(1)
	// The link drops: the next command logs in again.
	terms, _ := p.Terminals(ctx(t), tg)
	terms.Close()
	if res, err := p.Run(ctx(t), tg, term.ExecOptions{Command: "echo b"}); err != nil || res.Output != "b\n" {
		t.Fatalf("%+v %v", res, err)
	}
	logins(2)

	for range 2 {
		if err := p.WithFiles(ctx(t), tg, func(c *files.Client) error {
			_, err := c.List(ctx(t), "/home/alice", false)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	logins(3)

	// A session with an open shell is never idle.
	sh, err := p.OpenShell(ctx(t), tg, term.PersistOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.CloseIdle(0)
	if res, err := sh.Run(ctx(t), "echo in-shell"); err != nil || res.Output != "in-shell\n" {
		t.Fatalf("%+v %v", res, err)
	}
	sh.Close()
	sh.Close() // twice is fine
	p.CloseIdle(0)
	if _, err := p.Run(ctx(t), tg, term.ExecOptions{Command: "echo c"}); err != nil {
		t.Fatal(err)
	}
	logins(4) // a new terminal session; the idle file session was closed
	if err := p.WithFiles(ctx(t), tg, func(*files.Client) error { return nil }); err != nil {
		t.Fatal(err)
	}
	logins(5)

	p.Close()
	if _, err := p.Run(ctx(t), tg, term.ExecOptions{Command: "echo d"}); !errors.Is(err, rdclient.ErrPoolClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

func TestPoolConcurrent(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", Devices: []string{"222"}})
	p := &rdclient.Pool{Client: &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}}
	defer p.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := range 20 {
		id := []string{"123456789", "222"}[i%2]
		tg, _ := rdclient.NewTarget(id, config.Server{IDServer: srv.IDServer(), Key: srv.Key})
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := p.Run(ctx(t), tg, term.ExecOptions{Command: "echo " + id})
			if err == nil && res.Output != id+"\n" {
				err = fmt.Errorf("output %q", res.Output)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if srv.Logins != 2 {
		t.Fatalf("%d logins for 2 devices", srv.Logins)
	}
}

func TestPoolMaxSessions(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", Devices: []string{"222", "333"}, OfflineIDs: []string{"444"}})
	tg := map[string]*rdclient.Target{}
	for _, id := range []string{"123456789", "222", "333", "444"} {
		tg[id], _ = rdclient.NewTarget(id, config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	}
	p := &rdclient.Pool{Client: &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}, Idle: -1, MaxSessions: 2}
	defer p.Close()
	run := func(id string) {
		t.Helper()
		if res, err := p.Run(ctx(t), tg[id], term.ExecOptions{Command: "echo " + id}); err != nil || res.Output != id+"\n" {
			t.Fatalf("%s: %+v %v", id, res, err)
		}
		time.Sleep(2 * time.Millisecond) // a coarse clock still orders the uses
	}
	open := func() string {
		st := p.Stats()
		s := fmt.Sprintf("%d:", st.Sessions)
		for _, d := range st.Devices {
			if d.Terminal {
				s += " " + d.ID
			}
		}
		return s
	}
	run("123456789")
	run("222")
	run("333") // the least recently used one goes
	if got := open(); got != "2: 222 333" {
		t.Fatalf("open %q", got)
	}
	run("222")
	run("123456789") // 333 is now the oldest
	if got := open(); got != "2: 123456789 222" {
		t.Fatalf("open %q", got)
	}
	// Busy sessions stay: two shells, and a third device goes over the bound.
	sh1, err := p.OpenShell(ctx(t), tg["123456789"], term.PersistOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sh1.Close()
	sh2, err := p.OpenShell(ctx(t), tg["222"], term.PersistOptions{})
	if err != nil {
		t.Fatal(err)
	}
	run("333")
	if got := open(); got != "3: 123456789 222 333" {
		t.Fatalf("open %q", got)
	}
	st := p.Stats()
	if d := st.Devices[0]; d.ID != "123456789" || d.Busy != 1 || d.Logins != 2 || d.TerminalUsed.IsZero() || d.Files || d.Name != "123456789" {
		t.Fatalf("stats %+v", d)
	}
	// Evict ends the shell on the device; the next command logs in again.
	if !p.Evict(tg["222"]) || p.Evict(tg["222"]) {
		t.Fatal("evict")
	}
	if _, err := sh2.Run(ctx(t), "echo x"); err == nil {
		t.Fatal("a shell on an evicted device still runs")
	}
	sh2.Close()
	run("222")
	if d := p.Stats().Devices[1]; d.ID != "222" || d.Logins != 2 || d.Busy != 0 {
		t.Fatalf("after evict %+v", d)
	}
	// A failed login is kept for Stats.
	if _, err := p.Run(ctx(t), tg["444"], term.ExecOptions{Command: "echo"}); err == nil {
		t.Fatal("offline device ran")
	}
	if d := p.Stats().Devices[3]; d.ID != "444" || d.LastError == "" || d.LastErrorAt.IsZero() || d.Terminal {
		t.Fatalf("offline %+v", d)
	}
}

// TestPoolMaxSessionsRace hammers a bounded pool from many goroutines (run
// it with -race): every command must succeed although sessions are closed
// under it.
func TestPoolMaxSessionsRace(t *testing.T) {
	ids := []string{"123456789", "222", "333", "555"}
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", Devices: ids[1:], Files: map[string]string{"/home/alice/a.txt": "a"}})
	p := &rdclient.Pool{Client: &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}, Idle: -1, MaxSessions: 2}
	defer p.Close()
	tg := make([]*rdclient.Target, len(ids))
	for i, id := range ids {
		tg[i], _ = rdclient.NewTarget(id, config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	}
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := tg[i%len(tg)]
			var err error
			switch i % 6 {
			case 0, 1, 2:
				var res term.ExecResult
				res, err = p.Run(ctx(t), d, term.ExecOptions{Command: "echo " + d.ID})
				if err == nil && res.Output != d.ID+"\n" {
					err = fmt.Errorf("output %q", res.Output)
				}
			case 3:
				err = p.WithFiles(ctx(t), d, func(c *files.Client) error {
					_, err := c.List(ctx(t), "/home/alice", false)
					return err
				})
			case 4:
				var sh *rdclient.Shell
				if sh, err = p.OpenShell(ctx(t), d, term.PersistOptions{}); err == nil {
					var res term.ShellResult
					res, err = sh.Run(ctx(t), "echo s")
					if err == nil && res.Output != "s\n" {
						err = fmt.Errorf("shell output %q", res.Output)
					}
					sh.Close()
				}
			case 5:
				p.Stats()
				p.CloseIdle(time.Hour)
			}
			if err != nil {
				errs <- fmt.Errorf("%d on %s: %w", i, d.ID, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// With nothing busy any more, one more login brings the pool back to the bound.
	if _, err := p.Run(ctx(t), tg[0], term.ExecOptions{Command: "echo end"}); err != nil {
		t.Fatal(err)
	}
	p.Evict(tg[0])
	if _, err := p.Run(ctx(t), tg[0], term.ExecOptions{Command: "echo end"}); err != nil {
		t.Fatal(err)
	}
	if st := p.Stats(); st.Sessions > 2 {
		t.Fatalf("%d sessions open, bound 2: %+v", st.Sessions, st.Devices)
	}
}

func TestScreenshot(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw"})
	tg, _ := rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	c := &rdclient.Client{Secrets: rdclient.StaticPassword("pw")}
	png, err := c.Screenshot(ctx(t), tg, -1)
	if err != nil || !bytes.Equal(png, testpeer.ScreenshotPNG()) {
		t.Fatalf("%d bytes, %v", len(png), err)
	}
	if _, err := c.Screenshot(ctx(t), tg, 1); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(srv.Screenshots) != "[0 1]" {
		t.Fatalf("displays %v", srv.Screenshots)
	}
	if o := srv.RemoteOptions[0]; o.GetDisableClipboard() != pb.OptionMessage_Yes || o.GetDisableAudio() != pb.OptionMessage_Yes {
		t.Fatalf("remote options %v", o)
	}

	srv = testpeer.Start(t, testpeer.Options{Password: "pw", ScreenshotError: "Failed to take screenshot"})
	tg, _ = rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	var se *rdclient.ScreenshotError
	if _, err := c.Screenshot(ctx(t), tg, 0); !errors.As(err, &se) || se.Msg != "Failed to take screenshot" {
		t.Fatalf("device error: %v", err)
	}

	// An old device ignores the request: the caller's deadline ends it.
	srv = testpeer.Start(t, testpeer.Options{Password: "pw", NoScreenshot: true})
	tg, _ = rdclient.NewTarget("123456789", config.Server{IDServer: srv.IDServer(), Key: srv.Key})
	short, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := c.Screenshot(short, tg, 0); rdclient.Classify(err) != rdclient.StatusTimeout {
		t.Fatalf("no answer: %v (%s)", err, rdclient.Classify(err))
	}
}

func TestUnreached(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw", OfflineIDs: []string{"444"}})
	dial := func(id, pw string) error {
		tg, _ := rdclient.NewTarget(id, config.Server{IDServer: srv.IDServer(), Key: srv.Key})
		_, err := (&rdclient.Client{Secrets: rdclient.StaticPassword(pw)}).Terminals(ctx(t), tg)
		return err
	}
	if err := dial("444", "pw"); !rdclient.Unreached(err) || rdclient.Classify(err) != rdclient.StatusOffline {
		t.Fatalf("offline: %v", err)
	}
	if err := dial("123456789", "wrong"); err == nil || rdclient.Unreached(err) {
		t.Fatalf("wrong password: %v", err)
	}
	if rdclient.Unreached(context.DeadlineExceeded) || rdclient.Unreached(nil) {
		t.Fatal("only Dial marks errors")
	}
}

// roundTripTo sends every request to one test server, whatever its host.
type roundTripTo struct {
	addr string
	n    atomic.Int32
}

func (r *roundTripTo) RoundTrip(req *http.Request) (*http.Response, error) {
	r.n.Add(1)
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = "http", r.addr
	return http.DefaultTransport.RoundTrip(req)
}

func TestClientHTTP(t *testing.T) {
	srv := testpeer.Start(t, testpeer.Options{Password: "pw"})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/ab/personal", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"guid":"g1"}`)
	})
	mux.HandleFunc("POST /api/ab/shared/profiles", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"total":0,"data":[]}`)
	})
	mux.HandleFunc("POST /api/ab/peers", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"total":1,"data":[{"id":"123456789","password":"pw"}]}`)
	})
	panel := httptest.NewServer(mux)
	defer panel.Close()

	st, _ := config.Open(filepath.Join(t.TempDir(), "config.json"))
	st.Update(func(c *config.Config) error {
		// Only the client's own transport reaches this host.
		c.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key, API: "https://panel.invalid", Token: "tok"}
		c.DefaultServer = "test"
		return nil
	})
	rt := &roundTripTo{addr: strings.TrimPrefix(panel.URL, "http://")}
	c := &rdclient.Client{Config: st, HTTP: &http.Client{Transport: rt, Timeout: 5 * time.Second}}
	tg, err := c.Resolve("123456789", nil)
	if err != nil {
		t.Fatal(err)
	}
	terms, err := c.Terminals(ctx(t), tg)
	if err != nil {
		t.Fatalf("the address book password was not found: %v", err)
	}
	terms.Close()
	if rt.n.Load() == 0 {
		t.Fatal("Client.HTTP was not used")
	}
}
