package rendezvous

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/bropines/rdcli/pkg/crypto"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/wire"
)

// OnlineBatch is how many IDs QueryOnline asks hbbs about at once.
const OnlineBatch = 5000

// QueryOnline asks hbbs which of the IDs are online now (registered within
// its timeout, ~30 s), with one OnlineRequest per OnlineBatch IDs; hbbs
// answers with a bitmap. No access token is sent. timeout bounds each batch
// (default 10 s).
//
// The open-source hbbs answers OnlineRequest only on its NAT-test port
// (the rendezvous port minus one, 21115 with defaults), as a single
// plaintext framed message with no key exchange; its rendezvous port
// silently drops the request. Pro servers answer on the rendezvous port
// after a key exchange instead. The TCP path therefore tries the NAT-test
// port first and falls back to the rendezvous-port flow.
func QueryOnline(ctx context.Context, srv Server, ids []string, timeout time.Duration) (map[string]bool, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	out := make(map[string]bool, len(ids))
	var uniq []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if _, seen := out[id]; id == "" || seen {
			continue
		}
		out[id] = false
		uniq = append(uniq, id)
	}
	for len(uniq) > 0 {
		n := min(len(uniq), OnlineBatch)
		if err := queryOnline(ctx, srv, uniq[:n], timeout, out); err != nil {
			return nil, err
		}
		uniq = uniq[n:]
	}
	return out, nil
}

// natTestAddr returns the address of hbbs's NAT-test listener for the
// given ID server: the same host, one port below the rendezvous port.
func natTestAddr(idServer string) string {
	host, portStr, err := net.SplitHostPort(idServer)
	if err != nil {
		return wire.WithPort(idServer, PortRendezvous-1)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 1 {
		return idServer
	}
	return net.JoinHostPort(host, strconv.Itoa(port-1))
}

// queryOnlineNAT asks the open-source hbbs for the online states on its
// NAT-test port: one plaintext OnlineRequest, one OnlineResponse, no key
// exchange. It writes to out only on success.
func queryOnlineNAT(ctx context.Context, srv Server, ids []string, timeout time.Duration, out map[string]bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := wire.DialTCP(ctx, natTestAddr(srv.IDServer))
	if err != nil {
		return fail(CodeUnreachable, "cannot reach the ID server: %v", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s := &secureConn{conn: conn}
	if err := s.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineRequest{OnlineRequest: &pb.OnlineRequest{
		Id: "rdcli", Peers: ids,
	}}}); err != nil {
		return fail(CodeNetwork, "ID server connection failed: %v", err)
	}
	deadline, _ := ctx.Deadline()
	for {
		conn.SetReadDeadline(deadline)
		in, err := s.recv()
		if err != nil {
			return fail(CodeNetwork, "ID server connection failed: %v", err)
		}
		r := in.GetOnlineResponse()
		if r == nil {
			continue
		}
		states := r.GetStates()
		for i, id := range ids {
			out[id] = i/8 < len(states) && states[i/8]&(0x80>>(i%8)) != 0
		}
		return nil
	}
}

func queryOnline(ctx context.Context, srv Server, ids []string, timeout time.Duration, out map[string]bool) error {
	if !wire.IsWS(srv.IDServer) {
		// Open-source hbbs: the NAT-test port is the only listener that
		// answers OnlineRequest. The query is idempotent and normally
		// answers in well under a second, so try it twice with a short
		// budget each; if neither answers, fall through to the
		// rendezvous-port flow below (Pro servers) with the time left.
		perAttempt := timeout / 3
		if perAttempt > 3*time.Second {
			perAttempt = 3 * time.Second
		}
		if perAttempt < time.Second {
			perAttempt = time.Second
		}
		for attempt := 0; attempt < 2; attempt++ {
			if err := queryOnlineNAT(ctx, srv, ids, perAttempt, out); err == nil {
				return nil
			}
		}
	}
	serverKey, err := crypto.ParseServerKey(srv.Key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := wire.Dial(ctx, srv.IDServer, PortRendezvous, srv.Insecure)
	if err != nil {
		return fail(CodeUnreachable, "cannot reach the ID server: %v", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s := &secureConn{conn: conn}
	if !wire.IsWS(srv.IDServer) {
		if err := s.serverKeyExchange(serverKey, false); err != nil {
			return err
		}
	}
	if err := s.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineRequest{OnlineRequest: &pb.OnlineRequest{
		Id: "rdcli", Peers: ids,
	}}}); err != nil {
		return fail(CodeNetwork, "ID server connection failed: %v", err)
	}
	deadline, _ := ctx.Deadline()
	for {
		conn.SetReadDeadline(deadline)
		in, err := s.recv()
		if err != nil {
			var ne net.Error
			switch {
			case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
				return fail(CodeTimeout, "the ID server did not answer the online query")
			case ctx.Err() != nil:
				return ctx.Err()
			case errors.As(err, &ne) && ne.Timeout():
				return fail(CodeTimeout, "the ID server did not answer the online query")
			}
			return fail(CodeNetwork, "ID server connection failed: %v", err)
		}
		r := in.GetOnlineResponse()
		if r == nil {
			continue
		}
		states := r.GetStates()
		for i, id := range ids {
			out[id] = i/8 < len(states) && states[i/8]&(0x80>>(i%8)) != 0
		}
		return nil
	}
}
