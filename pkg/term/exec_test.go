package term

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestCleanOutput(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain\r\ntext\n", "plain\ntext\n"},
		{"\x1b[1;31mred\x1b[0m done", "red done"},
		{"\x1b]0;title\x07after", "after"},
		{"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\", "link"},
		{"ab\bc", "ac"},
		{"bell\x07 nul\x00 del\x7f", "bell nul del"},
		{"c1 \u009b31mcsi", "c1 csi"},
		{"\x1b(Bcharset", "charset"},
		{"progress 10%\rprogress 100%\n", "progress 10%\nprogress 100%\n"},
		// Windows consoles position the cursor instead of printing line ends.
		{"PS C:\\> dir\x1b[2;1HVolume\x1b[3;1Hfile.txt", "PS C:\\> dir\nVolume\nfile.txt"},
		{"bad \xff utf8", "bad \uFFFD utf8"},
		{"unterminated \x1b[12", "unterminated "},
		{"tab\tok", "tab\tok"},
		// ...and move it forward instead of printing blanks.
		{"Name\x1b[4CMode\x1b[Cx", "Name    Mode x"},
	}
	for _, c := range cases {
		if got := CleanOutput([]byte(c.in)); got != c.want {
			t.Errorf("CleanOutput(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCapText(t *testing.T) {
	if s, cut := capText("short", 100); s != "short" || cut {
		t.Fatalf("short: %q %v", s, cut)
	}
	in := strings.Repeat("я", 1000) // 2 bytes each
	s, cut := capText(in, 301)
	if !cut || !utf8.ValidString(s) || !strings.HasPrefix(s, "яяя") || !strings.HasSuffix(s, "яяя") || !strings.Contains(s, "bytes left out") {
		t.Fatalf("cut: %v %q", cut, s)
	}
	if len(s) > 301+40 {
		t.Fatalf("cut to %d bytes", len(s))
	}
}

func TestCapBuffer(t *testing.T) {
	b := &capBuffer{max: 10}
	b.Write([]byte("01234"))
	b.Write([]byte("56789abcdefghij"))
	if b.total != 20 || b.dropped != 10 {
		t.Fatalf("total %d dropped %d", b.total, b.dropped)
	}
	if got := string(b.Bytes()); got != "01234\n[... 10 bytes left out ...]\nfghij" {
		t.Fatalf("%q", got)
	}
	small := &capBuffer{max: 100}
	small.Write([]byte("abc"))
	if string(small.Bytes()) != "abc" {
		t.Fatalf("%q", small.Bytes())
	}
}

func TestTermSubNeverBlocks(t *testing.T) {
	s := newTermSub(1)
	defer close(s.gone)
	done := make(chan struct{})
	go func() {
		for i := range 5000 { // nobody reads yet
			s.push(event{data: []byte{byte(i)}})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("push blocked on a reader that does not read")
	}
	for i := range 5000 {
		if ev := <-s.ch; len(ev.data) != 1 || ev.data[0] != byte(i) {
			t.Fatalf("event %d out of order: %v", i, ev.data)
		}
	}
	// Past the bound, output is dropped with one note.
	big := make([]byte, maxQueued/2+1)
	s.push(event{data: big})
	s.push(event{data: big})
	s.push(event{data: big})
	if ev := <-s.ch; len(ev.data) != len(big) {
		t.Fatal("first chunk lost")
	}
	if ev := <-s.ch; ev.err == nil {
		t.Fatalf("no drop note: %d bytes", len(ev.data))
	}
}
