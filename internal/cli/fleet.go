package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/selector"
	"github.com/bropines/rdcli/pkg/term"
)

// Exit codes over several devices: the worst outcome wins.
const (
	exitFleetFailed      = 1 // a command failed (exit code not 0) or a device reported an error
	exitFleetUnreachable = 3 // a device was offline, refused, timed out, could not do it, or was skipped
)

// fleetStdout and fleetStderr are where results go (tests swap them).
var fleetStdout, fleetStderr io.Writer = os.Stdout, os.Stderr

// fleetFlags select several devices and say how to run on them.
type fleetFlags struct {
	targets        multiFlag
	file           string
	parallel       int
	timeout        time.Duration
	connectTimeout time.Duration
	skipOffline    bool
	canary         int
	stopOnFail     string
	json           bool
	groupOutput    bool
}

func (ff *fleetFlags) register(fs *flag.FlagSet, timeoutHelp string) {
	fs.Var(&ff.targets, "t", "run on the devices this selector picks (repeatable; see rdcli help select)")
	fs.StringVar(&ff.file, "T", "", "run on the devices listed in this file (IDs or aliases, one per line)")
	fs.IntVar(&ff.parallel, "parallel", 8, "with -t/-T: devices worked on at a time")
	fs.DurationVar(&ff.timeout, "timeout", 0, "with -t/-T: "+timeoutHelp)
	fs.DurationVar(&ff.connectTimeout, "connect-timeout", 15*time.Second, "with -t/-T: time limit for reaching and logging in to one device")
	fs.BoolVar(&ff.skipOffline, "skip-offline", false, "with -t/-T: leave offline devices out of the report and the exit code")
	fs.IntVar(&ff.canary, "canary", 0, "with -t/-T: run on the first N devices, and on the rest only if all of them succeed")
	fs.StringVar(&ff.stopOnFail, "stop-on-fail", "", "with -t/-T: start no more devices once this share has failed (like 20%)")
	fs.BoolVar(&ff.json, "json", false, "with -t/-T: print one JSON object per device (NDJSON) instead of text")
	fs.BoolVar(&ff.groupOutput, "group-output", false, "with -t/-T: print identical output once, with the devices that gave it")
}

func (ff *fleetFlags) active() bool { return len(ff.targets) > 0 || ff.file != "" }

// fleetDevice is one selected device.
type fleetDevice struct {
	t   *target
	sel *selector.Device
}

func (d *fleetDevice) name() string { return d.t.Name() }

// fleetResult is the outcome on one device.
type fleetResult struct {
	ID       string          `json:"device"`
	Alias    string          `json:"alias,omitempty"`
	Status   rdclient.Status `json:"status"`
	ExitCode *int            `json:"exit_code,omitempty"`
	Output   string          `json:"output,omitempty"`
	Error    string          `json:"error,omitempty"`
	Duration float64         `json:"duration_s"`
	// Truncated: the output was cut to --max-output.
	Truncated bool `json:"truncated,omitempty"`

	name string
}

// fleetPrompter answers for devices worked on in parallel: nobody can be
// asked for a password then.
type fleetPrompter struct{}

func (fleetPrompter) Password(bool) (string, error) {
	return "", errors.New("no password for this device: remember it once (rdcli ls DEVICE: --remember), keep it in the address book, or pass one for all devices (RDCLI_PASSWORD, --password-stdin)")
}

func (fleetPrompter) TwoFactor(bool) (string, error) {
	return "", errors.New("the device asks for a 2FA code, which cannot be entered for several devices at once")
}

func (fleetPrompter) Status(string)  {}
func (fleetPrompter) CanRetry() bool { return false }

var _ peer.Prompter = fleetPrompter{}

// selectDevices resolves -t and -T to devices, in inventory order, each once.
func (ff *fleetFlags) selectDevices(ctx context.Context, cf *connFlags) ([]*fleetDevice, error) {
	if cf.approval {
		return nil, usagef("--approval needs a person at each device; it does not go with -t/-T")
	}
	cf.prompter = fleetPrompter{}
	var exprs []*selector.Expr
	for _, s := range ff.targets {
		e, err := selector.Parse(s, nil)
		if err != nil {
			return nil, usagef("-t %q: %v", s, err)
		}
		exprs = append(exprs, e)
	}
	var listed []string
	if ff.file != "" {
		var err error
		if listed, err = readTargetsFile(ff.file); err != nil {
			return nil, err
		}
	}
	// A list of plain IDs needs no inventory.
	needInventory := false
	for _, e := range exprs {
		ids, ok := e.ExplicitIDs()
		if !ok {
			needInventory = true
			break
		}
		listed = append(listed, ids...)
	}
	var picked []*selector.Device
	seen := map[string]bool{}
	add := func(d *selector.Device) {
		if !seen[d.ID] {
			seen[d.ID] = true
			picked = append(picked, d)
		}
	}
	inv, err := cf.inventory(ctx, needInventory)
	if err != nil {
		return nil, err
	}
	byID := map[string]*selector.Device{}
	for _, d := range inv {
		byID[d.ID] = d
	}
	sh, _ := cf.shared()
	cfg := sh.store.Get()
	for _, name := range listed {
		id, _ := cfg.ResolvePeer(name)
		id = peer.NormalizeID(id)
		if d := byID[id]; d != nil {
			add(d)
		} else {
			add(&selector.Device{ID: id})
		}
	}
	if needInventory {
		if slices.ContainsFunc(exprs, (*selector.Expr).NeedsOnline) {
			cf.fillOnline(ctx, inv)
		}
		got, err := selector.Select(inv, exprs...)
		if err != nil {
			return nil, err
		}
		for _, d := range got {
			add(d)
		}
	}
	if len(picked) == 0 {
		return nil, errors.New("no device matches")
	}
	var out []*fleetDevice
	for _, sd := range picked {
		t, err := cf.resolve(sd.ID)
		if err != nil {
			return nil, err
		}
		if err := t.secrets(ctx); err != nil {
			return nil, err
		}
		t.client.ConnectTimeout = ff.connectTimeout
		t.client.NoApprovalWait = true
		if t.Alias == "" {
			t.Alias = sd.Alias
		}
		out = append(out, &fleetDevice{t: t, sel: sd})
	}
	return out, nil
}

func readTargetsFile(path string) ([]string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// inventory is the devices rdcli knows: the config's aliases and, when
// wanted, the address books of the profile.
func (cf *connFlags) inventory(ctx context.Context, books bool) ([]*selector.Device, error) {
	sh, err := cf.shared()
	if err != nil {
		return nil, err
	}
	cfg := sh.store.Get()
	byID := map[string]*selector.Device{}
	var order []string
	get := func(id string) *selector.Device {
		d := byID[id]
		if d == nil {
			d = &selector.Device{ID: id}
			byID[id] = d
			order = append(order, id)
		}
		return d
	}
	ids := make([]string, 0, len(cfg.Peers))
	for id := range cfg.Peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		get(id).Alias = cfg.Peers[id].Alias
	}
	if books {
		if err := cf.addBooks(ctx, sh, cfg, get); err != nil {
			cf.logf("address book: %v", err)
		}
	}
	out := make([]*selector.Device, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out, nil
}

func (cf *connFlags) addBooks(ctx context.Context, sh *shared, cfg *config.Config, get func(string) *selector.Device) error {
	_, prof, err := cfg.Server(cf.server)
	if err != nil || prof == nil {
		return err
	}
	token := cf.override().Token
	if token == "" {
		token = prof.Token
	}
	cache := sh.books.ForProfile(prof, token)
	if cache == nil {
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	peers, err := cache.Peers(actx)
	for _, p := range peers {
		d := get(peer.NormalizeID(p.ID))
		if d.Alias == "" {
			d.Alias = p.Alias
		}
		if d.Hostname == "" {
			d.Hostname = p.Hostname
		}
		if d.User == "" {
			d.User = p.Username
		}
		if d.Platform == "" {
			d.Platform, d.OS = p.Platform, string(caps.ParseOS(p.Platform))
		}
		if d.Note == "" {
			d.Note = p.Note
		}
		for _, tg := range p.Tags {
			if !slices.Contains(d.Tags, tg) {
				d.Tags = append(d.Tags, tg)
			}
		}
		if p.Book != "" && !slices.Contains(d.Books, p.Book) {
			d.Books = append(d.Books, p.Book)
		}
	}
	return err
}

// fillOnline asks hbbs which devices are online.
func (cf *connFlags) fillOnline(ctx context.Context, devs []*selector.Device) {
	if len(devs) == 0 {
		return
	}
	var ts []*rdclient.Target
	var c *rdclient.Client
	for _, d := range devs {
		t, err := cf.resolve(d.ID)
		if err != nil {
			continue
		}
		c = t.client
		ts = append(ts, t.Target)
	}
	if c == nil {
		return
	}
	on, err := c.Online(ctx, ts)
	if err != nil {
		cf.logf("cannot ask the server which devices are online: %v", err)
		return
	}
	for _, d := range devs {
		if v, ok := on[d.ID]; ok {
			d.Online = &v
		}
	}
}

// fleetJob works on one device.
type fleetJob func(ctx context.Context, d *fleetDevice) fleetResult

// run works on the devices and reports; its error carries the exit code.
func (ff *fleetFlags) run(ctx context.Context, cf *connFlags, devs []*fleetDevice, job fleetJob) error {
	stopPct := -1.0
	if s := strings.TrimSpace(ff.stopOnFail); s != "" {
		v, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		if err != nil || v < 0 || v > 100 {
			return usagef("--stop-on-fail takes a share like 20%%, not %q", s)
		}
		stopPct = v
	}
	if ff.parallel < 1 {
		ff.parallel = 1
	}
	// Offline devices are known before connecting.
	var sel []*selector.Device
	for _, d := range devs {
		if d.sel.Online == nil {
			sel = append(sel, d.sel)
		}
	}
	cf.fillOnline(ctx, sel)

	results := make([]fleetResult, len(devs))
	for i, d := range devs {
		results[i] = fleetResult{ID: d.t.ID, Alias: d.t.Alias, name: d.name(), Status: rdclient.StatusNotStarted}
	}
	out := &fleetOutput{ff: ff}
	var mu sync.Mutex
	failed := 0
	stopped := false
	runOne := func(i int) {
		d := devs[i]
		start := time.Now()
		var r fleetResult
		if d.sel.Online != nil && !*d.sel.Online {
			r = fleetResult{Status: rdclient.StatusOffline, Error: "the device is offline"}
		} else {
			r = job(ctx, d)
		}
		r.ID, r.Alias, r.name = d.t.ID, d.t.Alias, d.name()
		r.Duration = time.Since(start).Round(10 * time.Millisecond).Seconds()
		mu.Lock()
		results[i] = r
		if r.Status != rdclient.StatusOK && !(r.Status == rdclient.StatusOffline && ff.skipOffline) {
			failed++
			if stopPct >= 0 && float64(failed)*100 > stopPct*float64(len(devs)) {
				stopped = true
			}
		}
		mu.Unlock()
		out.device(r)
	}
	work := func(idx []int) {
		next := make(chan int)
		var wg sync.WaitGroup
		for range min(ff.parallel, len(idx)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					mu.Lock()
					stop := stopped
					mu.Unlock()
					if stop || ctx.Err() != nil {
						continue // stays not_started
					}
					runOne(i)
				}
			}()
		}
		for _, i := range idx {
			mu.Lock()
			stop := stopped
			mu.Unlock()
			if stop || ctx.Err() != nil {
				break
			}
			next <- i
		}
		close(next)
		wg.Wait()
	}
	all := make([]int, len(devs))
	for i := range all {
		all[i] = i
	}
	n := min(ff.canary, len(devs))
	if n > 0 {
		work(all[:n])
		mu.Lock()
		canaryFailed := failed > 0
		mu.Unlock()
		if !canaryFailed {
			work(all[n:])
		} else {
			cf.logf("a canary device failed: the other %d devices were not started", len(devs)-n)
		}
	} else {
		work(all)
	}
	if stopped {
		left := 0
		for _, r := range results {
			if r.Status == rdclient.StatusNotStarted {
				left++
			}
		}
		cf.logf("more than %s%% of the devices failed: the other %d were not started", strings.TrimSuffix(strings.TrimSpace(ff.stopOnFail), "%"), left)
	}
	return out.finish(cf, results)
}

// fleetOutput prints results as devices finish and the summary at the end.
type fleetOutput struct {
	ff *fleetFlags
	mu sync.Mutex
}

func (o *fleetOutput) device(r fleetResult) {
	if o.ff.groupOutput && !o.ff.json {
		return
	}
	if o.ff.skipOffline && r.Status == rdclient.StatusOffline {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ff.json {
		b, _ := json.Marshal(r)
		fleetStdout.Write(append(b, '\n'))
		return
	}
	prefix := "[" + term.Sanitize(r.name) + "] "
	w := bufio.NewWriter(fleetStdout)
	for _, line := range splitLines(r.Output) {
		w.WriteString(prefix + line + "\n")
	}
	if r.Error != "" {
		w.WriteString(prefix + "rdcli: " + term.Sanitize(r.Error) + "\n")
	}
	w.Flush()
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func (o *fleetOutput) finish(cf *connFlags, results []fleetResult) error {
	var shown []fleetResult
	for _, r := range results {
		if !(o.ff.skipOffline && r.Status == rdclient.StatusOffline) {
			shown = append(shown, r)
		}
	}
	if o.ff.groupOutput && !o.ff.json {
		printGroups(shown)
	}
	if !o.ff.json && !cf.quiet {
		printSummary(fleetStderr, shown)
	}
	worst := 0
	for _, r := range shown {
		switch r.Status {
		case rdclient.StatusOK:
		case rdclient.StatusExitNonzero, rdclient.StatusError:
			worst = max(worst, exitFleetFailed)
		default:
			worst = exitFleetUnreachable
		}
	}
	if worst != 0 {
		return exitError{worst}
	}
	return nil
}

// printGroups prints each distinct output once, after the devices that gave it.
func printGroups(rs []fleetResult) {
	type group struct {
		key   string
		names []string
		r     fleetResult
	}
	var groups []*group
	idx := map[string]*group{}
	for _, r := range rs {
		key := string(r.Status) + "\x00" + r.Output + "\x00" + r.Error
		if r.ExitCode != nil {
			key += "\x00" + strconv.Itoa(*r.ExitCode)
		}
		g := idx[key]
		if g == nil {
			g = &group{key: key, r: r}
			idx[key] = g
			groups = append(groups, g)
		}
		g.names = append(g.names, term.Sanitize(r.name))
	}
	sort.SliceStable(groups, func(i, j int) bool { return len(groups[i].names) > len(groups[j].names) })
	w := bufio.NewWriter(fleetStdout)
	for i, g := range groups {
		if i > 0 {
			w.WriteString("\n")
		}
		head := fmt.Sprintf("=== %d device(s): %s", len(g.names), strings.Join(g.names, ", "))
		if g.r.Status != rdclient.StatusOK {
			head += " [" + string(g.r.Status)
			if g.r.ExitCode != nil {
				head += fmt.Sprintf(" %d", *g.r.ExitCode)
			}
			head += "]"
		}
		w.WriteString(head + "\n")
		if g.r.Output != "" {
			w.WriteString(g.r.Output)
			if !strings.HasSuffix(g.r.Output, "\n") {
				w.WriteString("\n")
			}
		}
		if g.r.Error != "" {
			w.WriteString("rdcli: " + term.Sanitize(g.r.Error) + "\n")
		}
	}
	w.Flush()
}

// printSummary prints a table of devices and statuses, then the counts.
func printSummary(out io.Writer, rs []fleetResult) {
	if len(rs) == 0 {
		return
	}
	fmt.Fprintln(out)
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tID\tSTATUS\tEXIT\tTIME")
	counts := map[rdclient.Status]int{}
	var order []rdclient.Status
	for _, r := range rs {
		exit := "-"
		if r.ExitCode != nil {
			exit = strconv.Itoa(*r.ExitCode)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%.1fs\n", term.Sanitize(r.name), r.ID, r.Status, exit, r.Duration)
		if counts[r.Status] == 0 {
			order = append(order, r.Status)
		}
		counts[r.Status]++
	}
	w.Flush()
	sort.SliceStable(order, func(i, j int) bool { return order[i].Severity() < order[j].Severity() })
	parts := make([]string, len(order))
	for i, s := range order {
		parts[i] = fmt.Sprintf("%d %s", counts[s], s)
	}
	fmt.Fprintf(out, "%d devices: %s\n", len(rs), strings.Join(parts, ", "))
}

// failResult turns an error into a result.
func failResult(err error) fleetResult {
	return fleetResult{Status: rdclient.Classify(err), Error: humanize(err)}
}

// selectHelp is "rdcli help select".
const selectHelp = `Picking devices with -t (shell -c, ls, cp, online)

  -t 123456789 -t office-pc      IDs and aliases (-t repeats)
  -t 123456789,987654321         the same, in one selector
  -t 'alias:kassa-*'             globs: * and ?
  -t 'os:windows tag:office'     space: all terms must match (AND)
  -t 'tag:office,warehouse'      comma: any of the values (OR)
  -t 'tag:office -host:test-*'   a leading - negates a term
  -t 'online os:linux'           online/offline asks the ID server first
  -t all                         every device rdcli knows
  -T hosts.txt                   IDs or aliases, one per line (# comments; - is stdin)

Keys: id, alias, host, user, os (windows, linux, macos, android, ios),
platform, tag, book, q (any text field), online, offline, all. rdcli knows
the devices in its config (aliases) and, after rdcli login, in the address
books: hostname, user, platform, note, tags. A key the inventory has no
data for matches nothing. Quote values with spaces: book:"Front desk".

Each device gets "[name] " in front of its lines and a summary at the end
(on stderr). --json prints one JSON object per device instead;
--group-output prints identical output once.

Exit code: 0 all succeeded; 1 a command failed somewhere (exit code not 0,
or an error on the device); 3 a device could not be reached or could not do
it (offline, wrong password, refused, timed out, no terminal, not started); 2 bad
command line.
`
