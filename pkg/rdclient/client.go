// Package rdclient connects to RustDesk devices: it resolves a device name
// to a server and an ID, finds the password, logs in, and keeps the config
// up to date. It is what rdcli's commands use, without flags, environment
// or console: a program (rdmcp) supplies its own secrets and logger.
package rdclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/forward"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rendezvous"
	"github.com/bropines/rdcli/pkg/term"
)

// Client connects to devices. The zero value works with an empty config;
// a Client is safe for concurrent use.
type Client struct {
	// Config holds the server profiles, aliases and remembered hashes (nil:
	// an empty in-memory config).
	Config *config.Store
	// Secrets finds device passwords (nil: DefaultSecrets(Config, Books)).
	Secrets SecretSource
	// Books caches the address books of the profiles' API servers (nil: a
	// shared default with a 2-minute TTL).
	Books *BookSet
	// HTTP makes the API server requests (address books, their passwords)
	// of the default Books; nil: a client with a 20 s timeout and the proxy
	// from the environment (HTTPS_PROXY, NO_PROXY). A program's own BookSet
	// takes BookSet.HTTP instead.
	HTTP *http.Client
	// Logger receives progress (Info) and protocol traces (Debug); text
	// from servers and devices in it is sanitized. nil: nothing is logged.
	Logger *slog.Logger

	// MyName is the name shown on the device (default "rdcli (<host>)").
	MyName string
	// Approval sends no password: the person at the device accepts.
	Approval bool
	// NoApprovalWait fails a login with peer.CodeApprovalRequired
	// (StatusApprovalRequired) when the device has no permanent password,
	// instead of waiting for a person to accept (fleets: nobody is there).
	NoApprovalWait bool
	// Prompter asks a person for a password or 2FA code (nil: nobody to ask).
	Prompter peer.Prompter
	// RememberHashes saves the hash that worked in Config (rdcli
	// --remember). A remembered hash that was replaced is updated anyway.
	RememberHashes bool
	// ConnectTimeout bounds a whole Dial: rendezvous, relay and login
	// (0: only ctx). RendezvousTimeout bounds the wait for the device's
	// answer at hbbs (default 20 s); OnlineTimeout an online query (10 s).
	ConnectTimeout    time.Duration
	RendezvousTimeout time.Duration
	OnlineTimeout     time.Duration

	once     sync.Once
	defBooks *BookSet
	defStore *config.Store
}

// Target is a device resolved before connecting: which server, which ID.
// Programs that keep no rdcli config may fill one in themselves.
type Target struct {
	// ID is the device ID without spaces.
	ID string
	// Alias is the config's name for it, if any.
	Alias string
	// Server is the profile name ("" for a server given only in RV).
	Server string
	// Profile is a copy of the server profile (API, our identity), if any.
	Profile *config.Server
	// RV is how to reach the device.
	RV rendezvous.Server

	mu      sync.Mutex
	session Secret // the secret that worked last, for later logins
}

// Override replaces parts of a profile (rdcli's --id-server, --relay,
// --key, --token, --insecure and their environment variables).
type Override struct {
	IDServer, Relay, Key, Token string
	Insecure                    bool
}

// ResolveOptions picks the server for Resolve.
type ResolveOptions struct {
	// Server is a profile name ("": the device's own profile, else the
	// default one).
	Server   string
	Override Override
}

// ErrNoServer and ErrNoKey: the config does not say how to reach the device.
var (
	ErrNoServer = errors.New("no server configured: run rdcli server import (from an installed RustDesk) or rdcli server add, or pass --id-server and --key")
	ErrNoKey    = errors.New("no server key: rdcli refuses to connect without it (the device's identity could not be verified); pass --key or set it in the profile")
	ErrNoDevice = errors.New("missing device id")
)

func (c *Client) init() {
	c.once.Do(func() {
		c.defBooks = &BookSet{HTTP: c.HTTP}
		c.defStore = config.OpenMemory(nil)
	})
}

func (c *Client) store() *config.Store {
	if c.Config != nil {
		return c.Config
	}
	c.init()
	return c.defStore
}

func (c *Client) books() *BookSet {
	if c.Books != nil {
		return c.Books
	}
	c.init()
	return c.defBooks
}

func (c *Client) secrets() SecretSource {
	if c.Secrets != nil {
		return c.Secrets
	}
	return DefaultSecrets(c.store(), c.books())
}

func (c *Client) logf(level slog.Level, format string, a ...any) {
	if c.Logger == nil || !c.Logger.Enabled(context.Background(), level) {
		return
	}
	c.Logger.Log(context.Background(), level, term.Sanitize(fmt.Sprintf(format, a...)))
}

func (c *Client) debugf(format string, a ...any) { c.logf(slog.LevelDebug, format, a...) }
func (c *Client) infof(format string, a ...any)  { c.logf(slog.LevelInfo, format, a...) }

// Resolve maps a device (an ID or an alias from the config) to a Target.
func (c *Client) Resolve(device string, o *ResolveOptions) (*Target, error) {
	if o == nil {
		o = &ResolveOptions{}
	}
	cfg := c.store().Get()
	name, prof, err := cfg.Server(o.Server)
	if err != nil {
		return nil, err
	}
	id, p := cfg.ResolvePeer(device)
	if p != nil && p.Server != "" && o.Server == "" && o.Override.IDServer == "" {
		if n, pr, err := cfg.Server(p.Server); err == nil && pr != nil {
			name, prof = n, pr
		}
	}
	t := &Target{ID: peer.NormalizeID(id), Server: name}
	if p != nil {
		t.Alias = p.Alias
	}
	if prof != nil {
		cp := *prof
		t.Profile = &cp
		t.RV = rendezvous.Server{IDServer: prof.IDServer, Relay: prof.Relay, Key: prof.Key, Token: prof.Token, Insecure: prof.Insecure}
	}
	ov := o.Override
	if ov.IDServer != "" && ov.IDServer != t.RV.IDServer {
		// The profile's token belongs to the profile's server: never hand it
		// to another ID server.
		t.RV.IDServer, t.RV.Token = ov.IDServer, ""
	}
	if ov.Relay != "" {
		t.RV.Relay = ov.Relay
	}
	if ov.Key != "" {
		t.RV.Key = ov.Key
	}
	if ov.Token != "" {
		t.RV.Token = ov.Token
	}
	t.RV.Insecure = t.RV.Insecure || ov.Insecure
	switch {
	case t.RV.IDServer == "":
		return nil, ErrNoServer
	case t.RV.Key == "":
		return nil, ErrNoKey
	case t.ID == "":
		return nil, ErrNoDevice
	}
	return t, nil
}

// NewTarget makes a Target from a server profile, without a config:
// for programs that keep the servers themselves. The profile's token
// goes to its own ID server only, as with Resolve.
func NewTarget(id string, profile config.Server) (*Target, error) {
	p := profile
	t := &Target{ID: peer.NormalizeID(id), Profile: &p,
		RV: rendezvous.Server{IDServer: p.IDServer, Relay: p.Relay, Key: p.Key, Token: p.Token, Insecure: p.Insecure}}
	switch {
	case t.RV.IDServer == "":
		return nil, ErrNoServer
	case t.RV.Key == "":
		return nil, ErrNoKey
	case t.ID == "":
		return nil, ErrNoDevice
	}
	return t, nil
}

// SessionCapabilities is what a logged-in device can do (caps.FromPeerInfo)
// plus whether the login needed a person: Unattended is Supported after a
// password or hash login, Unknown after an approval.
func SessionCapabilities(s *peer.Session, ct pb.ConnType) caps.Capabilities {
	c := caps.FromPeerInfo(s.PeerInfo, ct)
	if s.Hash != nil {
		c.Unattended = caps.Supported
	}
	return c
}

// Name is how to call the device in messages: its alias, else its ID.
func (t *Target) Name() string {
	if t.Alias != "" {
		return t.Alias
	}
	return t.ID
}

// Kind is a session type with its login fields.
type Kind struct {
	ConnType       pb.ConnType
	Login          func(*pb.LoginRequest)
	LoginErrorCode func(string) peer.Code
}

// Terminal is a TERMINAL session (term.NewTerminals, an interactive shell).
func Terminal(o term.ShellOptions) Kind {
	return Kind{ConnType: pb.ConnType_TERMINAL, Login: term.LoginFields(o, "", ""), LoginErrorCode: term.LoginErrorCode}
}

// FileTransfer is a FILE_TRANSFER session (files.New).
func FileTransfer() Kind {
	return Kind{ConnType: pb.ConnType_FILE_TRANSFER, Login: files.LoginFields("", false), LoginErrorCode: files.LoginErrorCode}
}

// PortForward is a PORT_FORWARD session to t (mux: multiplexed, RustDesk
// 1.5+; see forward).
func PortForward(t forward.Target, mux bool) Kind {
	return Kind{ConnType: pb.ConnType_PORT_FORWARD, Login: forward.LoginFields(t, mux), LoginErrorCode: forward.LoginErrorCode}
}

// Dial logs in to the device for one session kind.
func (c *Client) Dial(ctx context.Context, t *Target, k Kind) (*peer.Session, error) {
	if c.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.ConnectTimeout)
		defer cancel()
	}
	var sec Secret
	if !c.Approval {
		t.mu.Lock()
		sec = t.session
		t.mu.Unlock()
		if sec.empty() {
			var err error
			sec, err = c.secrets().Secret(ctx, t)
			if err != nil {
				c.debugf("password lookup for %s: %v", t.ID, err)
			}
		}
		if !sec.empty() {
			c.debugf("using the password from %s", sec.Source)
		}
	}
	myID := "rdcli"
	if t.Profile != nil && t.Profile.MyID != "" {
		myID = t.Profile.MyID
	}
	c.debugf("connecting to %s via %s", t.ID, t.RV.IDServer)
	s, err := peer.Connect(ctx, peer.Options{
		Server:            t.RV,
		PeerID:            t.ID,
		ConnType:          k.ConnType,
		Login:             k.Login,
		Password:          sec.Password,
		RememberedHash:    sec.Hash,
		RequestApproval:   c.Approval,
		NoApprovalWait:    c.NoApprovalWait,
		Prompter:          c.Prompter,
		MyID:              myID,
		MyName:            c.myName(),
		MyPlatform:        PlatformName(),
		LoginErrorCode:    k.LoginErrorCode,
		RendezvousTimeout: c.RendezvousTimeout,
		Debugf:            c.debugf,
	})
	if err != nil {
		var pe *peer.Error
		if !sec.empty() && errors.As(err, &pe) && pe.Code == peer.CodeWrongPassword {
			c.rejected(t, sec)
		}
		if ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
			err = fmt.Errorf("%w: %v", ctx.Err(), err)
		}
		if cp, r, ok := caps.Refusal(err.Error()); ok && errors.As(err, &pe) {
			err = &caps.UnsupportedError{Capability: cp, Reason: r, Why: pe.Msg + " (turned off in the device's RustDesk settings)", Err: err}
		}
		return nil, markUnreached(err)
	}
	if pi := s.PeerInfo; pi != nil {
		c.debugf("logged in to %s@%s (%s, RustDesk %s, key exchange v%d)", pi.GetUsername(), pi.GetHostname(), pi.GetPlatform(), pi.GetVersion(), s.KxVersion)
		// Several Windows sessions (console and RDP): the device waits
		// for a choice; take the current one. files.New does this itself.
		if ws := pi.GetWindowsSessions(); len(ws.GetSessions()) > 0 && k.ConnType != pb.ConnType_FILE_TRANSFER && k.ConnType != pb.ConnType_TERMINAL {
			s.Send(&pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{Union: &pb.Misc_SelectedSid{SelectedSid: ws.GetCurrentSid()}}}})
		}
	}
	if s.Hash != nil {
		t.mu.Lock()
		t.session = Secret{Hash: append([]byte(nil), s.Hash...), Source: "this session"}
		t.mu.Unlock()
		old := c.store().Get().RememberedHash(t.ID)
		replaced := sec.Source == SourceRemembered && old != nil && !bytes.Equal(old, s.Hash)
		if (c.RememberHashes || replaced) && !(old != nil && bytes.Equal(old, s.Hash)) {
			if err := c.store().Remember(t.ID, t.Server, s.Hash); err != nil {
				c.infof("cannot save the password: %v", err)
			} else {
				c.debugf("password remembered in %s", c.store().File())
			}
		}
	}
	return s, nil
}

// rejected handles a secret the device refused.
func (c *Client) rejected(t *Target, sec Secret) {
	t.mu.Lock()
	if bytes.Equal(t.session.Hash, sec.Hash) && t.session.Password == sec.Password {
		t.session = Secret{}
	}
	t.mu.Unlock()
	if sec.Source == SourceRemembered && sec.Hash != nil {
		if forgot, _ := c.store().Forget(t.ID, sec.Hash); forgot {
			c.infof("the remembered password no longer works and was forgotten")
		}
	}
	if r, ok := c.secrets().(Rejecter); ok {
		r.Rejected(t, sec)
	}
}

func (c *Client) myName() string {
	if c.MyName != "" {
		return c.MyName
	}
	if h := Hostname(); h != "" {
		return "rdcli (" + h + ")"
	}
	return "rdcli"
}

// Terminals logs in for a TERMINAL session that runs commands and shells.
func (c *Client) Terminals(ctx context.Context, t *Target) (*term.Terminals, error) {
	s, err := c.Dial(ctx, t, Terminal(term.ShellOptions{}))
	if err != nil {
		return nil, err
	}
	return term.NewTerminals(s), nil
}

// Files logs in for a FILE_TRANSFER session and checks that the device's
// file service answers. The session keeps itself alive until Close, past
// ctx. A Windows device with nobody logged on gives an error with
// caps.ReasonNoUser.
func (c *Client) Files(ctx context.Context, t *Target) (*files.Client, error) {
	// Windows: a session that ends without a transfer (ls) leaves the
	// connection manager with no client, and it quits; a session opened in
	// that moment is attached to the quitting process and never answered.
	// A healthy session gets the device's first listing within about a
	// second, so short probes find the dead ones fast; the last attempt
	// waits long, for slow links.
	const attempts = 4
	for i := 1; ; i++ {
		s, err := c.Dial(ctx, t, FileTransfer())
		if err != nil {
			return nil, err
		}
		if pi := s.PeerInfo; pi != nil && pi.GetUsername() == "" && len(pi.GetWindowsSessions().GetSessions()) == 0 && caps.ParseOS(pi.GetPlatform()) == caps.OSWindows {
			s.Close("")
			return nil, &caps.UnsupportedError{Capability: caps.Files, Reason: caps.ReasonNoUser, Why: "no user is logged on at the device; log on there first"}
		}
		kctx, cancel := context.WithCancel(context.Background())
		go s.KeepAlive(kctx, 20*time.Second)
		fc := files.New(s, c.debugf)
		go func() { <-fc.Done(); cancel() }()
		probe := 4 * time.Second
		if i == attempts {
			probe = 20 * time.Second
		}
		err = fc.Probe(ctx, probe)
		if err == nil {
			return fc, nil
		}
		fc.Close()
		if !errors.Is(err, files.ErrTimeout) || i == attempts {
			return nil, err
		}
		c.infof("the device's file service did not answer; reconnecting")
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Online asks the devices' servers which of them are online now, keyed by
// ID, with one query per server (see rendezvous.QueryOnline).
func (c *Client) Online(ctx context.Context, ts []*Target) (map[string]bool, error) {
	type key struct{ id, key string }
	groups := map[key][]*Target{}
	var order []key
	for _, t := range ts {
		k := key{t.RV.IDServer, t.RV.Key}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], t)
	}
	out := make(map[string]bool, len(ts))
	for _, k := range order {
		g := groups[k]
		ids := make([]string, len(g))
		for i, t := range g {
			ids[i] = t.ID
		}
		got, err := rendezvous.QueryOnline(ctx, g[0].RV, ids, c.OnlineTimeout)
		if err != nil {
			return out, err
		}
		for id, on := range got {
			out[id] = on
		}
	}
	return out, nil
}

// PlatformName is how RustDesk names the OS rdcli runs on.
func PlatformName() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "Mac OS"
	case "android":
		return "Android"
	default:
		return "Linux"
	}
}

// Hostname is this computer's short name.
func Hostname() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}
