package cli

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bropines/rdcli/pkg/caps"
)

// maxScript bounds a --script file: it is typed into the device's shell.
const maxScript = 1 << 20

// commandFlags are the command of rdcli shell: one for every device (-c,
// --script) and, over several devices, one per OS family (--windows,
// --posix and their --script- forms).
type commandFlags struct {
	command, script            string
	windows, posix             string
	windowsScript, posixScript string
	def, win, px               string // after resolve
}

func (c *commandFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.command, "c", "", "run this command in the shell, print its output and exit with its status")
	fs.StringVar(&c.script, "script", "", `like -c, with the command read from this file ("-": stdin); a whole script, several lines`)
	fs.StringVar(&c.windows, "windows", "", "with -t/-T: the command for Windows devices (PowerShell), instead of -c")
	fs.StringVar(&c.posix, "posix", "", "with -t/-T: the command for Linux and macOS devices, instead of -c")
	fs.StringVar(&c.windowsScript, "script-windows", "", "with -t/-T: --windows read from this file")
	fs.StringVar(&c.posixScript, "script-posix", "", "with -t/-T: --posix read from this file")
}

// perOS: a command was given for an OS family.
func (c *commandFlags) perOS() bool {
	return c.windows != "" || c.posix != "" || c.windowsScript != "" || c.posixScript != ""
}

// resolve reads the script files and checks that each kind of command is
// given once.
func (c *commandFlags) resolve() error {
	pick := func(name, cmd, fileFlag, file string) (string, error) {
		if cmd != "" && file != "" {
			return "", usagef("%s and %s exclude each other", name, fileFlag)
		}
		if file == "" {
			return cmd, nil
		}
		return readScript(fileFlag, file)
	}
	var err error
	if c.def, err = pick("-c", c.command, "--script", c.script); err != nil {
		return err
	}
	if c.win, err = pick("--windows", c.windows, "--script-windows", c.windowsScript); err != nil {
		return err
	}
	c.px, err = pick("--posix", c.posix, "--script-posix", c.posixScript)
	return err
}

// any: some command was given.
func (c *commandFlags) any() bool {
	return c.def != "" || c.win != "" || c.px != ""
}

// forOS is the command for a device of that OS ("" if none was given).
func (c *commandFlags) forOS(o caps.OS) string {
	switch o {
	case caps.OSWindows:
		if c.win != "" {
			return c.win
		}
	case caps.OSLinux, caps.OSMacOS:
		if c.px != "" {
			return c.px
		}
	}
	return c.def
}

// missingFor explains a device without a command.
func (c *commandFlags) missingFor(o caps.OS) string {
	switch o {
	case caps.OSWindows:
		return "no command for Windows devices (give --windows or -c)"
	case caps.OSLinux, caps.OSMacOS:
		return "no command for Linux and macOS devices (give --posix or -c)"
	}
	return fmt.Sprintf("no command for this device (platform %s; give -c)", o)
}

// readScript reads a script file: CRLF line ends become LF (a POSIX shell
// would see the \r), a UTF-8 BOM is dropped.
func readScript(flagName, path string) (string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxScript+1))
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", flagName, path, err)
	}
	if len(b) > maxScript {
		return "", usagef("%s %s: more than %s; copy it with cp and run that instead", flagName, path, humanBytes(maxScript))
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	b = bytes.TrimRight(b, "\n") // the shell adds its own line end
	if len(bytes.TrimSpace(b)) == 0 {
		return "", usagef("%s %s is empty", flagName, path)
	}
	return string(b), nil
}

// countStdin counts the file options that read stdin ("-").
func countStdin(paths ...string) int {
	n := 0
	for _, p := range paths {
		if p == "-" {
			n++
		}
	}
	return n
}
