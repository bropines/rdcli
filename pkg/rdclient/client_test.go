package rdclient_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rdclient"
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
	caps := rdclient.CapabilitiesOf(terms.PeerInfo())
	terms.Close()
	if caps.OS != rdclient.OSLinux || caps.Of(rdclient.CapTerminal) != rdclient.Supported || caps.Of(rdclient.CapForwardMux) != rdclient.Unsupported {
		t.Fatalf("capabilities %+v", caps)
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

func TestGuessCapabilities(t *testing.T) {
	a := rdclient.GuessCapabilities("Android", "1.4.2")
	if a.Of(rdclient.CapTerminal) != rdclient.Unsupported || a.Of(rdclient.CapFiles) != rdclient.Supported ||
		!errors.Is(a.Require(rdclient.CapTerminal), rdclient.ErrUnsupported) || rdclient.Classify(a.Require(rdclient.CapTerminal)) != rdclient.StatusUnsupported {
		t.Fatalf("android %+v", a)
	}
	w := rdclient.GuessCapabilities("Windows", "1.3.9")
	if w.Of(rdclient.CapTerminal) != rdclient.Unsupported || w.Of(rdclient.CapForwardMux) != rdclient.Unsupported {
		t.Fatalf("old windows %+v", w)
	}
	m := rdclient.GuessCapabilities("Mac OS", "")
	if m.OS != rdclient.OSMacOS || m.Of(rdclient.CapTerminal) != rdclient.Unknown || m.Require(rdclient.CapTerminal) != nil {
		t.Fatalf("mac %+v", m)
	}
	if rdclient.CompareVersions("1.10.0", "1.9") != 1 || rdclient.CompareVersions("1.4.1-beta", "1.4.1") != 0 {
		t.Fatal("versions")
	}
}
