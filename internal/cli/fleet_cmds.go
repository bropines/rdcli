package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/selector"
	"github.com/bropines/rdcli/pkg/term"
)

func init() {
	register("online", "show which devices are online (all known ones, or -t/-T)", runOnline)
}

// requireGuess: a device the inventory knows to have no terminal is not
// even dialled.
func requireGuess(d *fleetDevice, cp caps.Capability) error {
	if d.sel.Platform == "" && d.sel.Version == "" {
		return nil
	}
	return caps.Guess(d.sel.Platform, d.sel.Version).Require(cp)
}

// fleetExec runs a command on each device (rdcli shell -t ... -c).
func fleetExec(ctx context.Context, cf *connFlags, ff *fleetFlags, cmds *commandFlags, raw bool, maxOutput int) error {
	if !cmds.any() {
		return usagef("with -t/-T, shell needs -c COMMAND, --script FILE or --windows/--posix (an interactive shell is for one device)")
	}
	if ff.timeout <= 0 {
		ff.timeout = 60 * time.Second
	}
	devs, err := ff.selectDevices(ctx, cf)
	if err != nil {
		return err
	}
	return ff.run(ctx, cf, devs, func(ctx context.Context, d *fleetDevice) fleet.Result {
		if err := requireGuess(d, caps.Terminal); err != nil {
			return failResult(err)
		}
		if d.sel.Platform != "" && cmds.forOS(caps.ParseOS(d.sel.Platform)) == "" {
			return fleet.Result{Status: rdclient.StatusUnsupported, Err: cmds.missingFor(caps.ParseOS(d.sel.Platform))}
		}
		terms, err := d.t.client.Terminals(ctx, d.t.Target)
		if err != nil {
			return failResult(err)
		}
		defer terms.Close()
		if err := caps.FromPeerInfo(terms.PeerInfo(), pb.ConnType_TERMINAL).Require(caps.Terminal); err != nil {
			return failResult(err)
		}
		osFamily := caps.ParseOS(terms.PeerInfo().GetPlatform())
		command := cmds.forOS(osFamily)
		if command == "" {
			return fleet.Result{Status: rdclient.StatusUnsupported, Err: cmds.missingFor(osFamily)}
		}
		ectx, cancel := context.WithTimeout(ctx, ff.timeout)
		defer cancel()
		res, err := terms.Run(ectx, term.ExecOptions{Command: command, Raw: raw, MaxOutput: maxOutput})
		r := fleet.Result{Output: res.Output, Truncated: res.Truncated}
		switch {
		case ctx.Err() != nil:
			r.Status, r.Err = rdclient.StatusCancelled, "cancelled"
		case res.TimedOut || err != nil && ectx.Err() != nil && ctx.Err() == nil:
			r.Status, r.Err = rdclient.StatusTimeout, fmt.Sprintf("the command did not finish within %s", ff.timeout)
		case err != nil:
			fr := failResult(err)
			r.Status, r.Err = fr.Status, fr.Err
		case !res.ExitKnown:
			r.Status = rdclient.StatusOK
		default:
			code := res.ExitCode
			r.ExitCode = &code
			r.Status = rdclient.StatusOK
			if code != 0 {
				r.Status = rdclient.StatusExitNonzero
			}
		}
		return r
	})
}

// fleetLs lists a folder on each device (rdcli ls -t ... [:path]).
func fleetLs(ctx context.Context, cf *connFlags, ff *fleetFlags, pos []string, all, long bool) error {
	if len(pos) > 1 {
		return usagef("with -t/-T, ls takes at most one :path")
	}
	path := ""
	if len(pos) == 1 {
		path = strings.TrimPrefix(pos[0], ":")
	}
	devs, err := ff.selectDevices(ctx, cf)
	if err != nil {
		return err
	}
	return ff.run(ctx, cf, devs, func(ctx context.Context, d *fleetDevice) fleet.Result {
		if ff.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, ff.timeout)
			defer cancel()
		}
		if err := requireGuess(d, caps.Files); err != nil {
			return failResult(err)
		}
		c, done, err := openFiles(ctx, d.t)
		if err != nil {
			return failResult(err)
		}
		defer done()
		entries, err := c.List(ctx, homeRelative(path, c.Windows()), all)
		if err != nil {
			return failResult(err)
		}
		var b strings.Builder
		formatListing(&b, entries, long)
		return fleet.Result{Status: rdclient.StatusOK, Output: b.String()}
	})
}

// fleetCp copies files to each device, or from each device into
// <destination>/<device>/ (rdcli cp -t ...). The remote side is ":path".
func fleetCp(ctx context.Context, cf *connFlags, ff *fleetFlags, pos []string, opt files.TransferOptions) error {
	if len(pos) < 2 {
		return usagef("cp takes a source and a destination")
	}
	srcs, dst := pos[:len(pos)-1], pos[len(pos)-1]
	upload := strings.HasPrefix(dst, ":")
	for _, s := range srcs {
		if strings.HasPrefix(s, ":") == upload {
			return usagef("with -t/-T, one side of cp is :remote-path (on every device): cp -t SEL ./local :remote, or cp -t SEL :remote ./local-dir")
		}
	}
	if !upload {
		if st, err := os.Stat(dst); err == nil && !st.IsDir() {
			return usagef("%s is a file: files from several devices go into %s/<device>/", dst, dst)
		}
	}
	devs, err := ff.selectDevices(ctx, cf)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	dirs := map[string]string{}
	for _, d := range devs {
		name := localName(d.name())
		if used[name] {
			name = localName(d.name() + "-" + d.t.ID)
		}
		used[name] = true
		dirs[d.t.ID] = name
	}
	return ff.run(ctx, cf, devs, func(ctx context.Context, d *fleetDevice) fleet.Result {
		if ff.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, ff.timeout)
			defer cancel()
		}
		if err := requireGuess(d, caps.Files); err != nil {
			return failResult(err)
		}
		c, done, err := openFiles(ctx, d.t)
		if err != nil {
			return failResult(err)
		}
		defer done()
		var last files.Progress
		o := opt
		o.Progress = func(p files.Progress) { last = p }
		var lines []string
		for _, src := range srcs {
			if upload {
				remote := homeRelative(strings.TrimPrefix(dst, ":"), c.Windows())
				if len(srcs) > 1 && !strings.HasSuffix(remote, "/") && !strings.HasSuffix(remote, `\`) && remote != "~" {
					remote += map[bool]string{true: `\`, false: "/"}[c.Windows()]
				}
				err = c.Upload(ctx, src, remote, o)
			} else {
				local := filepath.Join(dst, dirs[d.t.ID])
				if err = os.MkdirAll(local, 0o755); err == nil {
					err = c.Download(ctx, homeRelative(strings.TrimPrefix(src, ":"), c.Windows()), local+string(filepath.Separator), o)
				}
			}
			if err != nil {
				if errors.Is(err, files.ErrIsDirectory) {
					err = fmt.Errorf("%w (use -r)", err)
				}
				return fleet.Result{Status: rdclient.Classify(err), Err: humanize(err), Output: strings.Join(lines, "")}
			}
			lines = append(lines, fmt.Sprintf("%s: %d files, %s\n", src, last.FilesDone, humanBytes(last.Done)))
		}
		return fleet.Result{Status: rdclient.StatusOK, Output: strings.Join(lines, "")}
	})
}

// localName makes a device name safe as a folder name.
func localName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
	s = strings.Trim(s, ". ")
	if s == "" {
		s = "_"
	}
	return s
}

func runOnline(ctx context.Context, args []string) error {
	fs := newFlagSet("online", "[-t SELECTOR]... [-T FILE] [flags]")
	var cf connFlags
	cf.register(fs, false)
	var ff fleetFlags
	fs.Var(&ff.targets, "t", "devices to check (repeatable; default: all devices in the config and the address books)")
	fs.StringVar(&ff.file, "T", "", "check the devices listed in this file (IDs or aliases, one per line)")
	asJSON := fs.Bool("json", false, "print one JSON object per device")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		ff.targets = append(ff.targets, pos...)
	}
	if !ff.active() {
		ff.targets = multiFlag{"all"}
	}
	devs, err := ff.selectDevices(ctx, &cf)
	if err != nil {
		return err
	}
	var unknown []*selector.Device
	for _, d := range devs {
		if d.sel.Online == nil {
			unknown = append(unknown, d.sel)
		}
	}
	cf.fillOnline(ctx, unknown)
	sort.SliceStable(devs, func(i, j int) bool { return onlineRank(devs[i]) < onlineRank(devs[j]) })
	if *asJSON {
		for _, d := range devs {
			var on any
			if d.sel.Online != nil {
				on = *d.sel.Online
			}
			b, _ := json.Marshal(map[string]any{"device": d.t.ID, "alias": d.t.Alias, "online": on, "platform": d.sel.Platform})
			fleetStdout.Write(append(b, '\n'))
		}
		return nil
	}
	w := tabwriter.NewWriter(fleetStdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tID\tONLINE\tPLATFORM")
	n := 0
	for _, d := range devs {
		on := "?"
		if d.sel.Online != nil {
			on = map[bool]string{true: "yes", false: "no"}[*d.sel.Online]
			if *d.sel.Online {
				n++
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", term.Sanitize(d.name()), d.t.ID, on, term.Sanitize(d.sel.Platform))
	}
	w.Flush()
	if !cf.quiet {
		fmt.Fprintf(fleetStderr, "%d of %d online\n", n, len(devs))
	}
	return nil
}

func onlineRank(d *fleetDevice) int {
	switch {
	case d.sel.Online == nil:
		return 2
	case *d.sel.Online:
		return 0
	}
	return 1
}
