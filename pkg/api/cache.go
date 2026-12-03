package api

import (
	"context"
	"sync"
	"time"
)

// PeerCache keeps one API server's address book entries (AllPeers) for a
// while, so that connecting to many devices reads the books once. Misses
// at the same time share one fetch; when a refresh fails, entries up to
// MaxStale old are still served.
type PeerCache struct {
	Client *Client
	// TTL is how long entries are fresh (default 2 minutes).
	TTL time.Duration
	// MaxStale is how old entries may get when refreshing fails (default 30
	// minutes; negative: never serve stale entries).
	MaxStale time.Duration

	mu      sync.Mutex
	peers   []Peer
	fetched time.Time
	err     error
	wait    chan struct{} // closed when the running fetch ends
}

// Peers returns every entry of the user's address books.
func (c *PeerCache) Peers(ctx context.Context) ([]Peer, error) {
	ttl, stale := c.TTL, c.MaxStale
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	if stale == 0 {
		stale = 30 * time.Minute
	}
	for {
		c.mu.Lock()
		if !c.fetched.IsZero() && time.Since(c.fetched) < ttl {
			p := c.peers
			c.mu.Unlock()
			return p, nil
		}
		if w := c.wait; w != nil {
			c.mu.Unlock()
			select {
			case <-w:
				c.mu.Lock()
				p, err, at := c.peers, c.err, c.fetched
				c.mu.Unlock()
				if err == nil || (!at.IsZero() && stale > 0 && time.Since(at) < stale) {
					return p, nil
				}
				return nil, err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		w := make(chan struct{})
		c.wait = w
		c.mu.Unlock()

		peers, err := c.Client.AllPeers(ctx)
		c.mu.Lock()
		c.wait = nil
		c.err = err
		if err == nil {
			c.peers, c.fetched = peers, time.Now()
		}
		p, at := c.peers, c.fetched
		c.mu.Unlock()
		close(w)
		if err == nil || (!at.IsZero() && stale > 0 && time.Since(at) < stale) {
			return p, nil
		}
		return nil, err
	}
}

// Lookup finds a device's entry: the first one that has a password or a
// hash, else the first one at all.
func (c *PeerCache) Lookup(ctx context.Context, id string) (Peer, bool, error) {
	peers, err := c.Peers(ctx)
	var found *Peer
	for i := range peers {
		p := &peers[i]
		if p.ID != id {
			continue
		}
		if p.Hash != "" || p.Password != "" {
			return *p, true, err
		}
		if found == nil {
			found = p
		}
	}
	if found != nil {
		return *found, true, err
	}
	return Peer{}, false, err
}

// Invalidate drops the entries: the next call fetches them again.
func (c *PeerCache) Invalidate() {
	c.mu.Lock()
	c.fetched = time.Time{}
	c.peers = nil
	c.mu.Unlock()
}
