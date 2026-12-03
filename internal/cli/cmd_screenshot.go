package cli

import (
	"context"
	"fmt"
	"os"
	"time"
)

func init() {
	register("screenshot", "save a screenshot taken by the device (PNG)", runScreenshot)
}

func runScreenshot(ctx context.Context, args []string) error {
	fs := newFlagSet("screenshot", "<device> [flags]")
	var cf connFlags
	cf.register(fs, true)
	out := fs.String("o", "", `PNG file to write ("-": stdout; default <device>-<time>.png)`)
	display := fs.Int("display", -1, "display number (default: the one the device shows first)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return usagef("screenshot takes one device")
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
