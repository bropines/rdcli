package testpeer

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// fakeShell keeps the state of a persistent shell opened by rdcli mcp
// (term.Shell): the working folder and variables carry over between
// commands, as in a real shell.
type fakeShell struct {
	c       strings.Builder // __rdcli_c being typed (POSIX)
	cwd     string
	vars    map[string]string
	pending int // a hung command's number, 0 if none
}

var (
	psB64   = regexp.MustCompile(`FromBase64String\('([^']*)'\)`)
	psBegin = regexp.MustCompile(`':B(\d+)>>'`)
	shBegin = regexp.MustCompile(`RDCLI:B(\d+)`)
)

// persistLine handles a line typed into a persistent shell; it reports
// false if the line is not part of that protocol.
func (s *Server) persistLine(p *pconn, id int32, fs *fakeShell, line string) bool {
	win := s.o.Platform == "Windows"
	if fs.cwd == "" {
		fs.cwd, fs.vars = "/home/alice", map[string]string{}
		if win {
			fs.cwd = `C:\Users\alice`
		}
	}
	switch {
	case win && strings.Contains(line, "':R:'"):
		p.send(termData(id, []byte("<<RDCLI:R:"+fs.cwd+">>\r\nPS> ")))
	case !win && strings.Contains(line, "RDCLI:R%s:%s"):
		p.send(termData(id, []byte("\x1eRDCLI:R:"+fs.cwd+"\x1e\r\n$ ")))
	case !win && line == "__rdcli_c=":
		fs.c.Reset()
	case !win && strings.HasPrefix(line, "__rdcli_c=${__rdcli_c}"):
		fs.c.WriteString(strings.TrimPrefix(line, "__rdcli_c=${__rdcli_c}"))
	case !win && strings.Contains(line, "eval") && shBegin.MatchString(line):
		n, _ := strconv.Atoi(shBegin.FindStringSubmatch(line)[1])
		cmd, _ := base64.StdEncoding.DecodeString(fs.c.String())
		fs.c.Reset()
		s.persistRun(p, id, fs, n, string(cmd), "\x1eRDCLI:B%d\x1e\r\n", "\x1eRDCLI:E%d:%d\x1e\r\n$ ")
	case win && psB64.MatchString(line) && psBegin.MatchString(line):
		n, _ := strconv.Atoi(psBegin.FindStringSubmatch(line)[1])
		cmd, _ := base64.StdEncoding.DecodeString(psB64.FindStringSubmatch(line)[1])
		s.persistRun(p, id, fs, n, string(cmd), "<<RDCLI:B%d>>\r\n", "<<RDCLI:E%d:%d>>\r\nPS> ")
	default:
		return false
	}
	return true
}

// persistRun runs commands separated by "; ": "cd DIR", "pwd", "set K=V",
// "get K", "slow MS" (prints, then ends MS later) and fakeCommand's.
func (s *Server) persistRun(p *pconn, id int32, fs *fakeShell, n int, line, begin, end string) {
	s.mu.Lock()
	s.Commands = append(s.Commands, line)
	s.mu.Unlock()
	p.send(termData(id, []byte(fmt.Sprintf(begin, n))))
	code := 0
	for _, cmd := range strings.Split(line, "; ") {
		name, arg, _ := strings.Cut(cmd, " ")
		out := ""
		switch name {
		case "cd":
			if strings.Contains(arg, "missing") {
				out, code = "cd: "+arg+": No such file or directory\n", 1
				break
			}
			if !strings.HasPrefix(arg, "/") && !strings.Contains(arg, ":") {
				arg = fs.cwd + "/" + arg
			}
			fs.cwd, code = arg, 0
		case "pwd":
			out, code = fs.cwd+"\n", 0
		case "set":
			k, v, _ := strings.Cut(arg, "=")
			fs.vars[k], code = v, 0
		case "get":
			out, code = fs.vars[arg]+"\n", 0
		case "slow":
			ms, _ := strconv.Atoi(arg)
			p.send(termData(id, []byte("started\r\n")))
			fs.pending = n
			go func() {
				time.Sleep(time.Duration(ms) * time.Millisecond)
				p.send(termData(id, []byte("finished\r\n"+fmt.Sprintf(end, n, 0))))
			}()
			return
		default:
			var hang bool
			out, code, hang = fakeCommand(cmd)
			if hang {
				fs.pending = n
				return
			}
		}
		p.send(termData(id, []byte(strings.ReplaceAll(out, "\n", "\r\n"))))
	}
	p.send(termData(id, []byte(fmt.Sprintf(end, n, code))))
}
