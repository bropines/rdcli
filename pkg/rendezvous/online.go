package rendezvous

import (
	"context"
	"errors"
	"net"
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
// answers with a bitmap. The server key is checked as when connecting; no
// access token is sent. timeout bounds each batch (default 10 s).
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

func queryOnline(ctx context.Context, srv Server, ids []string, timeout time.Duration, out map[string]bool) error {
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
