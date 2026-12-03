package config

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreConcurrentRemember(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	// Two stores on one file stand for two processes.
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := a
			if i%2 == 1 {
				s = b
			}
			if err := s.Remember(fmt.Sprint(100000000+i), "srv", []byte{byte(i)}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	c, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := c.Get()
	if len(got.Peers) != 40 {
		t.Fatalf("%d peers remembered, want 40", len(got.Peers))
	}
	for i := range 40 {
		if h := got.RememberedHash(fmt.Sprint(100000000 + i)); len(h) != 1 || h[0] != byte(i) {
			t.Fatalf("peer %d: hash %v", i, h)
		}
	}
	// a sees b's writes.
	if len(a.Get().Peers) != 40 {
		t.Fatalf("a sees %d peers", len(a.Get().Peers))
	}
}

func TestStoreForgetOnlyThatHash(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Remember("1", "", []byte{1})
	s.Remember("1", "", []byte{2}) // another login saved a newer hash
	if forgot, err := s.Forget("1", []byte{1}); forgot || err != nil {
		t.Fatalf("forgot the newer hash: %v %v", forgot, err)
	}
	if forgot, _ := s.Forget("1", []byte{2}); !forgot {
		t.Fatal("did not forget")
	}
	if s.Get().RememberedHash("1") != nil {
		t.Fatal("hash left")
	}
}

func TestStoreGetIsACopy(t *testing.T) {
	s := OpenMemory(&Config{Peers: map[string]*Peer{"1": {Alias: "x"}}})
	c := s.Get()
	c.Peers["1"].Alias = "changed"
	c.Peers["2"] = &Peer{}
	if g := s.Get(); g.Peers["1"].Alias != "x" || len(g.Peers) != 1 {
		t.Fatalf("store changed through a copy: %+v", g.Peers)
	}
	s.Update(func(c *Config) error { c.Peers["2"] = &Peer{Alias: "y"}; return nil })
	if len(s.Get().Peers) != 2 {
		t.Fatal("update lost")
	}
}

func TestStoreReloadsChangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, _ := Open(path)
	c := s.Get()
	c.Peers["9"] = &Peer{Alias: "nine"}
	time.Sleep(10 * time.Millisecond)
	if err := c.Save(); err != nil { // another program writes the file
		t.Fatal(err)
	}
	if s.Get().Peers["9"] == nil {
		t.Fatal("change on disk not seen")
	}
}
