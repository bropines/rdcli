package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/rdclient"
)

func init() {
	register("screenshot", "save a screenshot taken by the device (PNG; -t: of several devices)", runScreenshot)
}

func runScreenshot(ctx context.Context, args []string) error {
	fs := newFlagSet("screenshot", "<device> [flags] | -t SELECTOR... [-o DIR] [flags]")
	var cf connFlags
	cf.register(fs, true)
	var ff fleetFlags
	ff.register(fs, "time limit for one device's screenshot, login included")
	out := fs.String("o", "", `PNG file to write ("-": stdout; default <device>-<time>.png); with -t/-T a folder for <device>.png (default .)`)
	display := fs.Int("display", -1, "display number (default: the one the device shows first)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if ff.active() {
		if len(pos) != 0 {
			return usagef("with -t/-T, name no device: -t picks them")
		}
		return fleetScreenshot(ctx, &cf, &ff, *out, *display)
	}
	if len(pos) != 1 {
		fs.Usage()
		return usagef("screenshot takes one device (or -t for several)")
	}
	t, err := cf.resolve(pos[0])
	if err != nil {
		return err
	}
	if err := t.secrets(ctx); err != nil {
		return err
	}
	png, err := t.client.Screenshot(ctx, t.Target, *display)
	if err != nil {
		return err
	}
	if *out == "-" {
		_, err = os.Stdout.Write(png)
		return err
	}
	name := *out
	if name == "" {
		name = fmt.Sprintf("%s-%s.png", localName(t.Name()), time.Now().Format("20060102-150405"))
	}
	if err := os.WriteFile(name, png, 0o644); err != nil {
		return err
	}
	cf.logf("%s: %s", name, humanBytes(int64(len(png))))
	return nil
}

// fleetScreenshot saves a screenshot of each device as dir/<device>.png.
func fleetScreenshot(ctx context.Context, cf *connFlags, ff *fleetFlags, dir string, display int) error {
	if dir == "-" {
		return usagef("with -t/-T, -o is a folder for the pictures")
	}
	if dir == "" {
		dir = "."
	}
	if st, err := os.Stat(dir); err == nil && !st.IsDir() {
		return usagef("%s is a file: pictures from several devices go into a folder", dir)
	}
	devs, err := ff.selectDevices(ctx, cf)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	used := map[string]bool{}
	names := map[string]string{}
	for _, d := range devs {
		name := localName(d.name())
		if used[name] {
			name = localName(d.name() + "-" + d.t.ID)
		}
		used[name] = true
		names[d.t.ID] = filepath.Join(dir, name+".png")
	}
	return ff.run(ctx, cf, devs, func(ctx context.Context, d *fleetDevice) fleet.Result {
		if ff.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, ff.timeout)
			defer cancel()
		}
		if err := requireGuess(d, caps.Screen); err != nil {
			return failResult(err)
		}
		png, err := d.t.client.Screenshot(ctx, d.t.Target, display)
		if err != nil {
			return failResult(err)
		}
		if err := os.WriteFile(names[d.t.ID], png, 0o644); err != nil {
			return fleet.Result{Status: rdclient.StatusError, Err: err.Error()}
		}
		return fleet.Result{Status: rdclient.StatusOK, Output: fmt.Sprintf("%s: %s\n", names[d.t.ID], humanBytes(int64(len(png))))}
	})
}
