package rdclient

import (
	"context"
	"encoding/base64"
	"net/http"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/api"
	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/rendezvous"
)

// Secret is what logs in to a device. Neither field is ever logged.
type Secret struct {
	// Password is the plain password.
	Password string
	// Hash is SHA256(password || salt), as the address book and rdcli
	// --remember keep it (32 bytes).
	Hash []byte
	// Source names where it came from, for logs.
	Source string
}

func (s Secret) empty() bool { return s.Password == "" && s.Hash == nil }

// Sources of the secrets this package finds itself.
const (
	SourceRemembered  = "the config (--remember)"
	SourceAddressBook = "the address book"
	SourceStatic      = "the given password"
)

// SecretSource finds a device's secret. An empty Secret and no error: it
// does not know. An error is logged and treated as not knowing.
type SecretSource interface {
	Secret(ctx context.Context, t *Target) (Secret, error)
}

// Rejecter is a SecretSource that wants to hear about a secret the device
// refused (to drop it from a cache).
type Rejecter interface {
	Rejected(t *Target, s Secret)
}

// SecretFunc adapts a function to SecretSource.
type SecretFunc func(ctx context.Context, t *Target) (Secret, error)

// Secret calls f.
func (f SecretFunc) Secret(ctx context.Context, t *Target) (Secret, error) { return f(ctx, t) }

// Chain asks the sources in order; the first secret found wins. Refusals
// are passed to every source that is a Rejecter.
func Chain(srcs ...SecretSource) SecretSource { return chain(srcs) }

type chain []SecretSource

func (c chain) Secret(ctx context.Context, t *Target) (Secret, error) {
	var first error
	for _, s := range c {
		if s == nil {
			continue
		}
		sec, err := s.Secret(ctx, t)
		if !sec.empty() {
			return sec, nil
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return Secret{}, first
}

func (c chain) Rejected(t *Target, s Secret) {
	for _, src := range c {
		if r, ok := src.(Rejecter); ok {
			r.Rejected(t, s)
		}
	}
}

// StaticPassword is one password for every device (rdcli's RDCLI_PASSWORD
// and --password-stdin).
func StaticPassword(pw string) SecretSource {
	return SecretFunc(func(context.Context, *Target) (Secret, error) {
		if pw == "" {
			return Secret{}, nil
		}
		return Secret{Password: pw, Source: SourceStatic}, nil
	})
}

// Remembered is the hashes saved in the config with --remember.
func Remembered(st *config.Store) SecretSource {
	return SecretFunc(func(_ context.Context, t *Target) (Secret, error) {
		if h := st.Get().RememberedHash(t.ID); h != nil {
			return Secret{Hash: h, Source: SourceRemembered}, nil
		}
		return Secret{}, nil
	})
}

// AddressBook is the password or hash kept with the device in the
// address books of its profile's API server.
func AddressBook(b *BookSet) SecretSource { return bookSource{b} }

type bookSource struct{ b *BookSet }

func (s bookSource) Secret(ctx context.Context, t *Target) (Secret, error) {
	c := s.b.For(t)
	if c == nil {
		return Secret{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	p, ok, err := c.Lookup(ctx, t.ID)
	if !ok {
		return Secret{}, err
	}
	sec := Secret{Password: p.Password, Source: SourceAddressBook}
	if p.Book != "" {
		sec.Source += " " + `"` + p.Book + `"`
	}
	if h, err := base64.StdEncoding.DecodeString(p.Hash); err == nil && len(h) == 32 {
		sec.Hash = h
	}
	return sec, nil
}

// Rejected: the book may have changed since it was read.
func (s bookSource) Rejected(t *Target, _ Secret) {
	if c := s.b.For(t); c != nil {
		c.Invalidate()
	}
}

// DefaultSecrets is the remembered hashes, then the address book.
func DefaultSecrets(st *config.Store, b *BookSet) SecretSource {
	return Chain(Remembered(st), AddressBook(b))
}

// BookSet keeps one address book cache per API server and token.
type BookSet struct {
	// TTL and MaxStale configure the caches (see api.PeerCache).
	TTL, MaxStale time.Duration
	// HTTP makes the requests (nil: a client with a 20 s timeout and the
	// proxy from the environment). Set it before the first use.
	HTTP *http.Client

	mu sync.Mutex
	m  map[[2]string]*api.PeerCache
}

// For returns the cache for a device's profile, or nil when the profile
// has no API server or no login.
func (b *BookSet) For(t *Target) *api.PeerCache {
	if t.Profile == nil || t.Profile.API == "" || t.RV.Token == "" {
		return nil
	}
	return b.ForProfile(t.Profile, t.RV.Token)
}

// ForProfile returns the cache for a profile's API server and a token, or
// nil when there is none.
func (b *BookSet) ForProfile(p *config.Server, token string) *api.PeerCache {
	if p == nil || p.API == "" || token == "" {
		return nil
	}
	t := &Target{Profile: p, RV: rendezvous.Server{Token: token}}
	k := [2]string{t.Profile.API, t.RV.Token}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[[2]string]*api.PeerCache{}
	}
	c := b.m[k]
	if c == nil {
		c = &api.PeerCache{Client: &api.Client{Base: t.Profile.API, Token: t.RV.Token, ID: t.Profile.MyID, UUID: t.Profile.UUID, HTTP: b.HTTP},
			TTL: b.TTL, MaxStale: b.MaxStale}
		b.m[k] = c
	}
	return c
}
