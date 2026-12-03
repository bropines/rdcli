package selector

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func ptr(b bool) *bool { return &b }

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

var fleet = []*Device{
	{ID: "111111111", Alias: "kassa-1", Hostname: "KASSA1-PC", User: "ivanov", OS: "windows", Platform: "Windows", Version: "1.4.2",
		Groups: []string{"Бухгалтерия"}, Tags: []string{"kassa"}, Books: []string{"Office"}, Online: ptr(true)},
	{ID: "222222222", Alias: "kassa-2", OS: "windows", Version: "1.3.9", Tags: []string{"kassa", "test"}, Online: ptr(false),
		LastSeen: now.Add(-10 * 24 * time.Hour)},
	{ID: "333333333", Alias: "mac-ceo", Hostname: "ceo-air", OS: "macos", Version: "1.5.0", Groups: []string{"Отдел продаж"},
		Note: "ноутбук директора", LastSeen: now.Add(-30 * time.Minute)},
	{ID: "444444444", OS: "android", Platform: "Android", Tags: []string{"sklad"}},
}

func sel(t *testing.T, s string, o *Options) string {
	t.Helper()
	if o == nil {
		o = &Options{}
	}
	o.Now = func() time.Time { return now }
	e, err := Parse(s, o)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	got, err := Select(fleet, e)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	var ids []string
	for _, d := range got {
		ids = append(ids, d.ID[:1])
	}
	return strings.Join(ids, "")
}

func TestMatch(t *testing.T) {
	saved := map[string]string{"cash": "tag:kassa -tag:test", "loop": "@loop"}
	o := func() *Options {
		return &Options{
			Saved: func(n string) (string, error) {
				if s, ok := saved[n]; ok {
					return s, nil
				}
				return "", errors.New("no such set")
			},
			Keys: map[string]Matcher{"fact": func(d *Device, v string) (bool, error) {
				return v == "disk_low" && d.ID == "444444444", nil
			}},
		}
	}
	cases := map[string]string{
		"all":                         "1234",
		"*":                           "1234",
		"kassa-1":                     "1",
		"KASSA-*":                     "12",
		`111111111,"333 333 333"`:     "13",
		"id:2*":                       "2",
		"alias:mac-*":                 "3",
		"host:*-pc":                   "1",
		"user:Ivanov":                 "1",
		"os:windows":                  "12",
		"os:mac,android":              "34",
		"platform:android":            "4",
		`group:"Отдел продаж"`:        "3",
		"group:бухгалтерия":           "1",
		"tag:kassa,sklad":             "124",
		"tag:kassa -tag:test":         "1",
		"book:office":                 "1",
		"version:<1.4.0":              "2",
		"version:>=1.4.2":             "13",
		"version:1.4.*":               "1",
		"online":                      "1",
		"offline":                     "2",
		"-online":                     "234",
		"seen:>7d":                    "2",
		"seen:<1h":                    "13",
		`q:ноутбук`:                   "3",
		"q:kassa1":                    "1",
		"@cash":                       "1",
		"os:windows online":           "1",
		"fact:disk_low":               "4",
		"tag:kassa os:windows -@cash": "2",
	}
	for s, want := range cases {
		if got := sel(t, s, o()); got != want {
			t.Errorf("%q matched %q, want %q", s, got, want)
		}
	}
	for _, bad := range []string{"", "  ", "colour:red", `group:"x`, "-", "seen:7d", "seen:>7x", "tag:", "@nope", "@loop", "tag:a,,b"} {
		if _, err := Parse(bad, o()); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if _, err := Parse("@x", nil); err == nil {
		t.Error("@name without Saved")
	}
	if _, err := Parse("x", &Options{Keys: map[string]Matcher{"tag": nil}}); err == nil {
		t.Error("custom key shadows a built-in one")
	}
}

func TestStringAndHelpers(t *testing.T) {
	e, err := Parse(`TAG:kassa,"a b"   -os:Windows version:>=1.4 online @x`, &Options{Saved: func(string) (string, error) { return "all", nil }})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.String(); got != `tag:kassa,"a b" -os:Windows version:>=1.4 online @x` {
		t.Fatalf("String %q", got)
	}
	if !e.NeedsOnline() {
		t.Error("NeedsOnline")
	}
	if e2, _ := Parse("tag:a", nil); e2.NeedsOnline() {
		t.Error("NeedsOnline for tag")
	}
	for s, want := range map[string]string{`123,"456 789"`: "123,456789", "id:1,2": "1,2", "office": "", "id:1*": "", "1 2": "", "-1": ""} {
		e, _ := Parse(s, nil)
		ids, ok := e.ExplicitIDs()
		if got := strings.Join(ids, ","); got != want || ok != (want != "") {
			t.Errorf("ExplicitIDs(%q) = %q %v", s, got, ok)
		}
	}
}
