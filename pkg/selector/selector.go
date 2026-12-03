// Package selector parses and matches target selectors, the language rdcli
// (-t) and rdmcp use to pick devices:
//
//	office 123456789,987654321     a bare word is an ID or an alias (glob ok)
//	id:1,2  alias:kassa-*  host:*-pc  user:ivanov  os:windows,linux
//	group:"Sales dept"  tag:a,b  book:Office
//	version:<1.4.0  version:>=1.3  seen:>7d  seen:<1h
//	online  offline  all  *  @saved  -tag:test  q:"laptop"
//
// Terms separated by spaces must all match (AND); the values of one key,
// separated by commas, are alternatives (OR); a leading "-" negates a
// term. Matching is case-insensitive; "*" and "?" are globs. A value with
// spaces goes in double quotes. seen:>7d means last seen more than 7 days
// ago, seen:<1h within the last hour (units s, m, h, d, w). What a device
// does not tell (its version, whether it is online) matches no positive
// term. Programs add their own keys (rdmcp's fact:) with Options.Keys.
package selector

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Device is what a selector looks at.
type Device struct {
	ID, Alias, Hostname, User string
	// OS is the family: windows, linux, macos, android, ios (see
	// rdclient.ParseOS); Platform is RustDesk's name for it.
	OS, Platform string
	Version      string // RustDesk version
	Note         string
	Groups, Tags []string
	Books        []string // address books the device is in
	// Online: nil when unknown.
	Online *bool
	// LastSeen: zero when unknown (an online device counts as seen now).
	LastSeen time.Time
	// Extra is the caller's own data, for its Options.Keys matchers.
	Extra any
}

// Op is a comparison in front of a value (version:<1.4).
type Op string

const (
	OpEq Op = ""
	OpLT Op = "<"
	OpLE Op = "<="
	OpGT Op = ">"
	OpGE Op = ">="
)

// Matcher matches one value of a caller's key. Its value is the text
// after "key:" for one comma-separated alternative, as written.
type Matcher func(d *Device, value string) (bool, error)

// Options extends and configures Parse.
type Options struct {
	// Keys are extra keys (rdmcp's fact:); they may not shadow built-in ones.
	Keys map[string]Matcher
	// Saved resolves @name to the text of a selector.
	Saved func(name string) (string, error)
	// Now is the time seen: compares with (default time.Now).
	Now func() time.Time
}

// builtin keys and whether they take <, >, ...
var builtin = map[string]bool{
	"id": false, "alias": false, "host": false, "user": false, "os": false, "platform": false,
	"group": false, "tag": false, "book": false, "version": true, "seen": true, "q": false,
}

// Keys lists the built-in keys.
func Keys() []string {
	var ks []string
	for k := range builtin {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

type termKind int

const (
	kindKey  termKind = iota // key:values
	kindBare                 // id or alias
	kindAll
	kindOnline
	kindOffline
	kindSaved
)

type value struct {
	op  Op
	s   string
	dur time.Duration // seen:
}

type term struct {
	neg    bool
	kind   termKind
	key    string
	values []value
	name   string // @name
	sub    *Expr  // @name, parsed
}

// Expr is a parsed selector.
type Expr struct {
	terms []term
	o     *Options
}

// Parse parses a selector.
func Parse(s string, o *Options) (*Expr, error) {
	if o == nil {
		o = &Options{}
	}
	for k := range o.Keys {
		if _, ok := builtin[k]; ok {
			return nil, fmt.Errorf("selector key %q is built in", k)
		}
	}
	return parse(s, o, 0)
}

func parse(s string, o *Options, depth int) (*Expr, error) {
	if depth > 8 {
		return nil, errors.New("selector: @names nest too deep (a loop?)")
	}
	toks, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, errors.New("empty selector")
	}
	e := &Expr{o: o}
	for _, tok := range toks {
		t, err := parseTerm(tok, o, depth)
		if err != nil {
			return nil, err
		}
		e.terms = append(e.terms, t)
	}
	return e, nil
}

// tokenize splits on spaces outside double quotes; quotes are kept for
// parseTerm to strip per value.
func tokenize(s string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			cur.WriteRune(r)
		case unicode.IsSpace(r) && !inQ:
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if inQ {
		return nil, errors.New("selector: unbalanced quote")
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks, nil
}

// splitValues splits on commas outside quotes and strips the quotes.
func splitValues(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
		case r == ',' && !inQ:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, cur.String())
}

func isKey(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r == '_' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func parseTerm(tok string, o *Options, depth int) (term, error) {
	var t term
	if strings.HasPrefix(tok, "-") {
		t.neg = true
		tok = tok[1:]
		if tok == "" {
			return t, errors.New("selector: a lone \"-\"")
		}
	}
	switch low := strings.ToLower(tok); {
	case low == "all" || low == "*":
		t.kind = kindAll
		return t, nil
	case low == "online":
		t.kind = kindOnline
		return t, nil
	case low == "offline":
		t.kind = kindOffline
		return t, nil
	case strings.HasPrefix(tok, "@"):
		t.kind, t.name = kindSaved, tok[1:]
		if o.Saved == nil {
			return t, fmt.Errorf("selector: no saved selectors here (@%s)", t.name)
		}
		text, err := o.Saved(t.name)
		if err != nil {
			return t, fmt.Errorf("selector @%s: %w", t.name, err)
		}
		sub, err := parse(text, o, depth+1)
		if err != nil {
			return t, fmt.Errorf("selector @%s: %w", t.name, err)
		}
		t.sub = sub
		return t, nil
	}
	if i := strings.IndexByte(tok, ':'); i > 0 && isKey(strings.ToLower(tok[:i])) {
		key := strings.ToLower(tok[:i])
		ordered, isBuiltin := builtin[key]
		if _, custom := o.Keys[key]; !isBuiltin && !custom {
			return t, fmt.Errorf("selector: unknown key %q (keys: %s)", key, strings.Join(allKeys(o), ", "))
		}
		t.kind, t.key = kindKey, key
		for _, raw := range splitValues(tok[i+1:]) {
			v := value{s: raw}
			if ordered {
				v.op, v.s = splitOp(raw)
			}
			if v.s == "" {
				return t, fmt.Errorf("selector: empty value in %q", tok)
			}
			if key == "seen" {
				d, err := parseDuration(v.s)
				if err != nil {
					return t, fmt.Errorf("selector: %s: %w", tok, err)
				}
				if v.op == OpEq {
					return t, fmt.Errorf("selector: seen needs < or > (seen:>7d, seen:<1h), not %q", tok)
				}
				v.dur = d
			}
			t.values = append(t.values, v)
		}
		return t, nil
	}
	t.kind = kindBare
	for _, raw := range splitValues(tok) {
		if raw == "" {
			return t, fmt.Errorf("selector: empty value in %q", tok)
		}
		t.values = append(t.values, value{s: raw})
	}
	return t, nil
}

func allKeys(o *Options) []string {
	ks := Keys()
	for k := range o.Keys {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func splitOp(s string) (Op, string) {
	for _, op := range []Op{OpLE, OpGE, OpLT, OpGT} {
		if strings.HasPrefix(s, string(op)) {
			return op, s[len(op):]
		}
	}
	return OpEq, strings.TrimPrefix(s, "=")
}

func parseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty duration")
	}
	unit := s[len(s)-1]
	n, err := strconv.ParseFloat(s[:len(s)-1], 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad duration %q (like 30m, 12h, 7d, 2w)", s)
	}
	mult := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[unit]
	if mult == 0 {
		return 0, fmt.Errorf("bad duration %q (like 30m, 12h, 7d, 2w)", s)
	}
	return time.Duration(n * float64(mult)), nil
}

// Match reports whether d matches.
func (e *Expr) Match(d *Device) (bool, error) {
	for i := range e.terms {
		ok, err := e.matchTerm(&e.terms[i], d)
		if err != nil {
			return false, err
		}
		if ok == e.terms[i].neg {
			return false, nil
		}
	}
	return true, nil
}

func (e *Expr) matchTerm(t *term, d *Device) (bool, error) {
	switch t.kind {
	case kindAll:
		return true, nil
	case kindOnline:
		return d.Online != nil && *d.Online, nil
	case kindOffline:
		return d.Online != nil && !*d.Online, nil
	case kindSaved:
		return t.sub.Match(d)
	case kindBare:
		for _, v := range t.values {
			if glob(v.s, normID(d.ID)) || glob(normID(v.s), normID(d.ID)) || (d.Alias != "" && glob(v.s, d.Alias)) {
				return true, nil
			}
		}
		return false, nil
	}
	for _, v := range t.values {
		ok, err := e.matchValue(t.key, v, d)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func (e *Expr) matchValue(key string, v value, d *Device) (bool, error) {
	switch key {
	case "id":
		return glob(normID(v.s), normID(d.ID)), nil
	case "alias":
		return d.Alias != "" && glob(v.s, d.Alias), nil
	case "host":
		return d.Hostname != "" && glob(v.s, d.Hostname), nil
	case "user":
		return d.User != "" && glob(v.s, d.User), nil
	case "os":
		return d.OS != "" && glob(osAlias(v.s), d.OS), nil
	case "platform":
		return d.Platform != "" && glob(v.s, d.Platform), nil
	case "group":
		return anyGlob(v.s, d.Groups), nil
	case "tag":
		return anyGlob(v.s, d.Tags), nil
	case "book":
		return anyGlob(v.s, d.Books), nil
	case "q":
		q := strings.ToLower(v.s)
		for _, f := range append([]string{d.ID, d.Alias, d.Hostname, d.User, d.Note, d.Platform}, d.Tags...) {
			if q != "" && strings.Contains(strings.ToLower(f), q) {
				return true, nil
			}
		}
		return false, nil
	case "version":
		if d.Version == "" {
			return false, nil
		}
		if v.op == OpEq {
			return glob(v.s, d.Version), nil
		}
		return cmpOp(compareVersions(d.Version, v.s), v.op), nil
	case "seen":
		last := d.LastSeen
		if d.Online != nil && *d.Online {
			last = e.now()
		}
		if last.IsZero() {
			return false, nil
		}
		age := e.now().Sub(last)
		switch v.op {
		case OpGT, OpGE:
			return age >= v.dur, nil
		default:
			return age <= v.dur, nil
		}
	}
	return e.o.Keys[key](d, v.s)
}

func (e *Expr) now() time.Time {
	if e.o.Now != nil {
		return e.o.Now()
	}
	return time.Now()
}

func cmpOp(c int, op Op) bool {
	switch op {
	case OpLT:
		return c < 0
	case OpLE:
		return c <= 0
	case OpGT:
		return c > 0
	case OpGE:
		return c >= 0
	}
	return c == 0
}

func osAlias(s string) string {
	switch strings.ToLower(s) {
	case "mac", "osx", "darwin", "mac os", "macos":
		return "macos"
	case "win":
		return "windows"
	}
	return s
}

func normID(s string) string { return strings.Join(strings.Fields(s), "") }

func glob(pattern, s string) bool {
	p, x := strings.ToLower(pattern), strings.ToLower(s)
	if !strings.ContainsAny(p, "*?[") {
		return p == x
	}
	ok, err := path.Match(p, x)
	return err == nil && ok
}

func anyGlob(pattern string, vals []string) bool {
	for _, v := range vals {
		if glob(pattern, v) {
			return true
		}
	}
	return false
}

// compareVersions compares dotted versions numerically.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x = leadingInt(pa[i])
		}
		if i < len(pb) {
			y = leadingInt(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func leadingInt(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	v, _ := strconv.Atoi(s[:n])
	return v
}

// String is the selector in a canonical form (for audit logs and
// snapshots): keys lower-cased, values quoted where needed, @names kept.
func (e *Expr) String() string {
	parts := make([]string, len(e.terms))
	for i, t := range e.terms {
		var b strings.Builder
		if t.neg {
			b.WriteByte('-')
		}
		switch t.kind {
		case kindAll:
			b.WriteString("all")
		case kindOnline:
			b.WriteString("online")
		case kindOffline:
			b.WriteString("offline")
		case kindSaved:
			b.WriteString("@" + t.name)
		default:
			if t.kind == kindKey {
				b.WriteString(t.key + ":")
			}
			for j, v := range t.values {
				if j > 0 {
					b.WriteByte(',')
				}
				s := string(v.op) + v.s
				if strings.ContainsAny(v.s, " \t,\"") {
					s = string(v.op) + `"` + strings.ReplaceAll(v.s, `"`, "") + `"`
				}
				b.WriteString(s)
			}
		}
		parts[i] = b.String()
	}
	return strings.Join(parts, " ")
}

// NeedsOnline reports whether matching looks at Online or LastSeen, so a
// caller knows to find out which devices are online first.
func (e *Expr) NeedsOnline() bool {
	for _, t := range e.terms {
		switch {
		case t.kind == kindOnline, t.kind == kindOffline, t.kind == kindKey && t.key == "seen":
			return true
		case t.kind == kindSaved && t.sub.NeedsOnline():
			return true
		}
	}
	return false
}

// ExplicitIDs returns the IDs of a selector that is only a list of
// literal device IDs ("123,456" or "id:123,456"), so that a caller can
// skip the inventory; ok is false for anything else.
func (e *Expr) ExplicitIDs() (ids []string, ok bool) {
	if len(e.terms) != 1 {
		return nil, false
	}
	t := e.terms[0]
	if t.neg || !(t.kind == kindBare || t.kind == kindKey && t.key == "id") {
		return nil, false
	}
	for _, v := range t.values {
		id := normID(v.s)
		if id == "" || strings.ContainsAny(id, "*?[") || (t.kind == kindBare && !allDigits(id)) {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Select returns the devices that match any of the selectors (a union),
// in the order given, each once.
func Select(devs []*Device, exprs ...*Expr) ([]*Device, error) {
	var out []*Device
	for _, d := range devs {
		for _, e := range exprs {
			ok, err := e.Match(d)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, d)
				break
			}
		}
	}
	return out, nil
}
