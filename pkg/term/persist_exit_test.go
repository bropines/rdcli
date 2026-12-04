package term

import "testing"

func TestPSExit(t *testing.T) {
	for cmd, want := range map[string]bool{
		"exit":               true,
		"exit 5":             true,
		"Get-Date; Exit 3":   true,
		"if ($x) { exit 1 }": true,
		"\"exit code\"":      true, // a mention: harmless
		"$exit = 1":          false,
		"Exit-PSSession":     false,
		"Get-Process | Where-Object { $_.HasExited }": false,
		"New-Item -Name my-exit":                      false,
	} {
		if got := psExit.MatchString(cmd); got != want {
			t.Errorf("%q: %v, want %v", cmd, got, want)
		}
	}
}
