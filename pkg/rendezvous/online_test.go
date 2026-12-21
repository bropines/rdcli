package rendezvous

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/wire"
)

func TestNATTestAddr(t *testing.T) {
	for in, want := range map[string]string{
		"hbbs.example.com":       "hbbs.example.com:21115",
		"hbbs.example.com:21116": "hbbs.example.com:21115",
		"127.0.0.1:22116":        "127.0.0.1:22115",
		"[::1]:21116":            "[::1]:21115",
		"::1":                    "[::1]:21115",
	} {
		if got := natTestAddr(in); got != want {
			t.Errorf("natTestAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// The open-source hbbs sends no key exchange on the rendezvous port and
// answers OnlineRequest only on the NAT-test port below it. Stand up that
// pair: a rendezvous listener that stays silent, and a NAT-test listener
// that answers one plaintext query.
func TestQueryOnlineOpenSourceHBBS(t *testing.T) {
	var nat, rv net.Listener
	for try := 0; rv == nil; try++ {
		if try > 50 {
			t.Fatal("no adjacent free ports")
		}
		var err error
		if nat, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		port := nat.Addr().(*net.TCPAddr).Port
		if rv, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port+1)); err != nil {
			nat.Close()
		}
	}
	defer nat.Close()
	defer rv.Close()

	go func() { // rendezvous: accept, send nothing, drop OnlineRequest
		for {
			c, err := rv.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s := &secureConn{conn: wire.NewTCP(c)}
				s.recv() // whatever arrives, the connection just closes
			}()
		}
	}()
	asked := make(chan []string, 1)
	go func() {
		c, err := nat.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		s := &secureConn{conn: wire.NewTCP(c)}
		m, err := s.recv()
		if err != nil {
			return
		}
		peers := m.GetOnlineRequest().GetPeers()
		asked <- peers
		states := make([]byte, (len(peers)+7)/8)
		for i, id := range peers {
			if id == "222" {
				states[i/8] |= 0x80 >> (i % 8)
			}
		}
		s.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{
			OnlineResponse: &pb.OnlineResponse{States: states}}})
	}()

	srv := Server{IDServer: rv.Addr().String(), Key: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	got, err := QueryOnline(context.Background(), srv, []string{"111", "222", "333"}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got["111"] || !got["222"] || got["333"] {
		t.Fatalf("online = %v", got)
	}
	select {
	case peers := <-asked:
		if len(peers) != 3 {
			t.Fatalf("NAT-test port was asked about %v", peers)
		}
	default:
		t.Fatal("the answer did not come from the NAT-test port")
	}
}
