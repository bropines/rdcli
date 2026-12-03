package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/bropines/rdcli/internal/console"
	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/term"
)

// connFlags are the flags every connecting command takes.
type connFlags struct {
	server        string
	idServer      string
	relay         string
	key           string
	token         string
	insecure      bool
	passwordStdin bool
	approval      bool
	remember      bool
	noAB          bool
	myName        string
	verbose       bool
	quiet         bool
	// prompter replaces the terminal prompter (rdcli mcp: no terminal).
	prompter peer.Prompter
	sh       *shared
}

func (f *connFlags) register(fs *flag.FlagSet, allowPasswordStdin bool) {
	fs.StringVar(&f.server, "server", "", "server profile (see rdcli server list)")
	fs.StringVar(&f.idServer, "id-server", "", "ID server: host[:port] or ws(s)://host/ws/id (overrides the profile)")
	fs.StringVar(&f.relay, "relay", "", "relay server: host[:port] or ws(s):// URL (default: the one the ID server announces)")
	fs.StringVar(&f.key, "key", "", "server public key, base64 (overrides the profile)")
	fs.StringVar(&f.token, "token", "", "access token for servers that require login (default: from rdcli login; env RDCLI_TOKEN)")
	fs.BoolVar(&f.insecure, "insecure", false, "do not verify TLS certificates of wss:// servers")
	if allowPasswordStdin {
		fs.BoolVar(&f.passwordStdin, "password-stdin", false, "read the device password from the first line of stdin")
	}
	fs.BoolVar(&f.approval, "approval", false, "send no password; wait for the person at the device to accept")
	fs.BoolVar(&f.remember, "remember", false, "remember the password (as the peer's salted hash) in the config file")
	fs.BoolVar(&f.noAB, "no-ab", false, "do not look the device up in the address book for a password")
	fs.StringVar(&f.myName, "name", "", "name shown on the device (default: rdcli (<hostname>))")
	fs.BoolVar(&f.verbose, "v", false, "print protocol details")
	fs.BoolVar(&f.quiet, "q", false, "print no status messages")
}

// Log lines may carry text from the server or the device: sanitized.
func (f *connFlags) logf(format string, a ...any) {
	if !f.quiet {
		fmt.Fprint(os.Stderr, "rdcli: "+term.Sanitize(fmt.Sprintf(format, a...))+"\r\n")
	}
}

func (f *connFlags) debugf(format string, a ...any) {
	if f.verbose {
		fmt.Fprint(os.Stderr, "rdcli: "+term.Sanitize(fmt.Sprintf(format, a...))+"\r\n")
	}
}

// target is a resolved device with the client that connects to it.
type target struct {
	*rdclient.Target
	peerID string
	client *rdclient.Client
	flags  *connFlags
}

// shared is what every connection of a connFlags shares: the config, the
// address book caches, a password read from stdin.
type shared struct {
	once     sync.Once
	store    *config.Store
	storeErr error
	books    rdclient.BookSet
	pwMu     sync.Mutex
	pwRead   bool
	password string
	// client is the one Client when there is no terminal (prompter set).
	clientOnce sync.Once
	client     *rdclient.Client
	clientErr  error
}

func (f *connFlags) shared() (*shared, error) {
	if f.sh == nil {
		f.sh = &shared{}
	}
	f.sh.once.Do(func() { f.sh.store, f.sh.storeErr = config.Open("") })
	return f.sh, f.sh.storeErr
}

// override is the server settings from flags and the environment.
func (f *connFlags) override() rdclient.Override {
	pick := func(flagVal, env string) string {
		if flagVal != "" {
			return flagVal
		}
		return os.Getenv(env)
	}
	return rdclient.Override{
		IDServer: pick(f.idServer, "RDCLI_ID_SERVER"),
		Relay:    pick(f.relay, "RDCLI_RELAY"),
		Key:      pick(f.key, "RDCLI_KEY"),
		Token:    pick(f.token, "RDCLI_TOKEN"),
		Insecure: f.insecure,
	}
}

// newClient is a Client with the flags' settings.
func (f *connFlags) newClient(sh *shared) *rdclient.Client {
	return &rdclient.Client{
		Config:         sh.store,
		Books:          &sh.books,
		Logger:         f.logger(),
		MyName:         f.myName,
		Approval:       f.approval,
		RememberHashes: f.remember,
	}
}

// sharedClient is the one Client for every device when there is no
// terminal (a fleet, rdcli mcp: f.prompter is set).
func (f *connFlags) sharedClient() (*rdclient.Client, error) {
	sh, err := f.shared()
	if err != nil {
		return nil, err
	}
	sh.clientOnce.Do(func() {
		c := f.newClient(sh)
		c.Prompter = f.prompter
		c.Secrets, sh.clientErr = f.secretSource()
		sh.client = c
	})
	return sh.client, sh.clientErr
}

// resolve finds the server and the device id from flags, env and the
// config file.
func (f *connFlags) resolve(peerArg string) (*target, error) {
	sh, err := f.shared()
	if err != nil {
		return nil, err
	}
	c := f.newClient(sh)
	if f.prompter != nil {
		if c, err = f.sharedClient(); err != nil {
			return nil, err
		}
	}
	rt, err := c.Resolve(peerArg, &rdclient.ResolveOptions{Server: f.server, Override: f.override()})
	switch {
	case errors.Is(err, rdclient.ErrNoServer), errors.Is(err, rdclient.ErrNoKey), errors.Is(err, rdclient.ErrNoDevice):
		return nil, usagef("%s", err.Error())
	case err != nil:
		return nil, err
	}
	t := &target{Target: rt, peerID: rt.ID, client: c, flags: f}
	if f.prompter == nil {
		c.Prompter = &console.Prompter{PeerID: rt.ID, Quiet: f.quiet, NoRetry: f.passwordStdin || os.Getenv("RDCLI_PASSWORD") != ""}
	}
	return t, nil
}

// secrets sets up the password sources in order: --password-stdin,
// RDCLI_PASSWORD, the remembered hash, the address book.
func (t *target) secrets(ctx context.Context) error {
	if t.flags.sh != nil && t.client == t.flags.sh.client {
		return nil // the shared client of a fleet or rdcli mcp is set up
	}
	src, err := t.flags.secretSource()
	t.client.Secrets = src
	return err
}

// secretSource is the password sources (nil with --approval).
func (f *connFlags) secretSource() (rdclient.SecretSource, error) {
	if f.approval {
		return nil, nil
	}
	pw := os.Getenv("RDCLI_PASSWORD")
	if f.passwordStdin {
		sh := f.sh
		sh.pwMu.Lock()
		if !sh.pwRead {
			p, err := console.ReadPasswordStdin()
			if err != nil {
				sh.pwMu.Unlock()
				return nil, err
			}
			sh.password, sh.pwRead = p, true
		}
		pw = sh.password
		sh.pwMu.Unlock()
	}
	srcs := []rdclient.SecretSource{rdclient.StaticPassword(pw), rdclient.Remembered(f.sh.store)}
	if !f.noAB {
		srcs = append(srcs, rdclient.AddressBook(&f.sh.books))
	}
	return rdclient.Chain(srcs...), nil
}

// connect logs in for one session kind.
func (t *target) connect(ctx context.Context, connType pb.ConnType, login func(*pb.LoginRequest), loginCode func(string) peer.Code) (*peer.Session, error) {
	return t.client.Dial(ctx, t.Target, rdclient.Kind{ConnType: connType, Login: login, LoginErrorCode: loginCode})
}

// logger sends rdclient's messages where logf and debugf write.
func (f *connFlags) logger() *slog.Logger {
	return slog.New(stderrHandler{f})
}

type stderrHandler struct{ f *connFlags }

func (h stderrHandler) Enabled(_ context.Context, l slog.Level) bool {
	if l < slog.LevelInfo {
		return h.f.verbose
	}
	return !h.f.quiet || l >= slog.LevelError
}

func (h stderrHandler) Handle(_ context.Context, r slog.Record) error {
	fmt.Fprint(os.Stderr, "rdcli: "+term.Sanitize(r.Message)+"\r\n")
	return nil
}

func (h stderrHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h stderrHandler) WithGroup(string) slog.Handler      { return h }

func splitPeerPath(arg string) (peerPart, path string, remote bool) {
	// Windows local paths have a drive letter: C:\x is local.
	if len(arg) >= 2 && arg[1] == ':' && (len(arg) == 2 || arg[2] == '\\' || arg[2] == '/') {
		return "", arg, false
	}
	i := strings.IndexByte(arg, ':')
	if i <= 0 {
		return "", arg, false
	}
	return arg[:i], arg[i+1:], true
}
