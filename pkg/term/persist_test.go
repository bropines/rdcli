package term

import (
	"strings"
	"testing"
)

func TestShellRunFeed(t *testing.T) {
	for _, kind := range []ShellKind{ShellPOSIX, ShellPowerShell} {
		sh := &Shell{kind: kind, o: PersistOptions{MaxOutput: 1 << 10}}
		r := sh.newRun(7)
		stream := "echo of the line\r\n" + string(r.begin) + "\r\nline 1\r\n<<RDCLI:E6:0>> \x1eRDCLI:E6:0\x1e\r\nRDC" +
			string(r.endPre) + "5" + string(r.endSuf) + "\r\nprompt> "
		// In every split, the output and code come out the same.
		for step := 1; step <= 7; step++ {
			r = sh.newRun(7)
			var left []byte
			for i := 0; i < len(stream) && !r.done; i += step {
				left = r.feed([]byte(stream[i:min(i+step, len(stream))]))
			}
			got := string(r.out.Bytes())
			want := "line 1\r\n<<RDCLI:E6:0>> \x1eRDCLI:E6:0\x1e\r\nRDC"
			if !r.done || r.code != 5 || got != want || !strings.HasPrefix("\r\nprompt> ", string(left)) && step == 1 {
				t.Fatalf("%s step %d: done %v code %d out %q left %q", kind, step, r.done, r.code, got, left)
			}
		}
	}
	// Output that cannot start a marker is not held back.
	sh := &Shell{kind: ShellPOSIX, o: PersistOptions{MaxOutput: 1 << 10}}
	r := sh.newRun(1)
	r.feed([]byte(string(r.begin) + "\nstarted\r\n"))
	if got := string(r.out.Bytes()); got != "started\r\n" {
		t.Fatalf("held back: %q", got)
	}
	r.feed([]byte("x\x1eRDC"))
	if got := string(r.out.Bytes()); got != "started\r\nx" {
		t.Fatalf("marker start: %q", got)
	}
}
