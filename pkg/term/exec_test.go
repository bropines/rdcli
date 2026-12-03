package term

import (
	"strings"
	"testing"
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
