package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/selector"
	"github.com/bropines/rdcli/pkg/term"
)

func init() {
	register("inventory", "collect OS, hostname, uptime, CPU, memory and disk telemetry from devices", runInventory)
}

const inventoryPrefix = "RDINV|"

// inventoryResult is the telemetry and status collected from one device.
type inventoryResult struct {
	ID       string          `json:"device"`
	Alias    string          `json:"alias,omitempty"`
	Status   rdclient.Status `json:"status"`
	OS       string          `json:"os,omitempty"`
	Platform string          `json:"platform,omitempty"`
	Hostname string          `json:"hostname,omitempty"`
	Uptime   string          `json:"uptime,omitempty"`
	CPU      string          `json:"cpu,omitempty"`
	Memory   string          `json:"memory,omitempty"`
	DiskFree string          `json:"disk_free,omitempty"`
	Error    string          `json:"error,omitempty"`
	Duration float64         `json:"duration_s"`
	Attempts int             `json:"attempts,omitempty"`

	name string
}

// inventoryCmdFunc returns the telemetry command for an OS family (swapped in tests).
var inventoryCmdFunc = defaultInventoryCommand

func defaultInventoryCommand(osFamily caps.OS) (string, bool) {
	switch osFamily {
	case caps.OSLinux:
		return linuxInventoryCmd, true
	case caps.OSMacOS:
		return macosInventoryCmd, true
	case caps.OSWindows:
		return windowsInventoryCmd, true
	case caps.OSUnknown:
		// Unknown platform: try POSIX shell (Linux/macOS); Android/iOS are rejected by caps.Terminal.
		return posixInventoryCmd, true
	default:
		return "", false
	}
}

const linuxInventoryCmd = `printf 'RDINV|hostname=%s\n' "$(hostname 2>/dev/null || uname -n)"; ` +
	`printf 'RDINV|platform=%s\n' "$(uname -srm 2>/dev/null)"; ` +
	`if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null; [ -n "$PRETTY_NAME" ] && printf 'RDINV|distro=%s\n' "$PRETTY_NAME"; fi; ` +
	`printf 'RDINV|uptime=%s\n' "$(uptime -p 2>/dev/null || uptime 2>/dev/null)"; ` +
	`printf 'RDINV|cpu=%s\n' "$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)"; ` +
	`printf 'RDINV|load=%s\n' "$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)"; ` +
	`printf 'RDINV|mem=%s\n' "$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{if(t>0){avail=(a>0?a:f); printf "%d/%d", (t-avail)*1024, t*1024}}' /proc/meminfo 2>/dev/null)"; ` +
	`printf 'RDINV|disk=%s\n' "$(df -Pk / 2>/dev/null | awk 'NR==2{printf "%d/%d", $4*1024, $2*1024}')"; true`

const macosInventoryCmd = `printf 'RDINV|hostname=%s\n' "$(hostname -s 2>/dev/null || hostname)"; ` +
	`printf 'RDINV|platform=%s\n' "$(uname -srm 2>/dev/null)"; ` +
	`printf 'RDINV|distro=%s\n' "$(sw_vers -productVersion 2>/dev/null | awk '{if($0!="") print "macOS "$0}')"; ` +
	`printf 'RDINV|uptime=%s\n' "$(uptime 2>/dev/null)"; ` +
	`printf 'RDINV|cpu=%s\n' "$(sysctl -n hw.ncpu 2>/dev/null)"; ` +
	`printf 'RDINV|load=%s\n' "$(sysctl -n vm.loadavg 2>/dev/null | awk '{print $2}')"; ` +
	`printf 'RDINV|mem=%s\n' "$(vm_stat 2>/dev/null | awk -v ps="$(sysctl -n hw.pagesize 2>/dev/null || echo 4096)" -v tot="$(sysctl -n hw.memsize 2>/dev/null)" '/Pages active:/{a=$NF} /Pages wired down:/{w=$NF} END{gsub(/\./,"",a); gsub(/\./,"",w); if(tot>0) printf "%d/%d", (a+w)*ps, tot}')"; ` +
	`printf 'RDINV|disk=%s\n' "$(df -Pk / 2>/dev/null | awk 'NR==2{printf "%d/%d", $4*1024, $2*1024}')"; true`

const posixInventoryCmd = `if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then ` + macosInventoryCmd + `; else ` + linuxInventoryCmd + `; fi`

const windowsInventoryCmd = `powershell -NoProfile -NonInteractive -Command "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $d=Get-PSDrive ($env:SystemDrive.TrimEnd(':')); $up=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds; Write-Output ('RDINV|hostname='+$env:COMPUTERNAME); Write-Output ('RDINV|platform='+$os.Caption.Trim()+' '+$env:PROCESSOR_ARCHITECTURE); Write-Output ('RDINV|uptime_s='+$up); Write-Output ('RDINV|cpu='+$cs.NumberOfLogicalProcessors); Write-Output ('RDINV|mem='+(($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)*1024)+'/'+($os.TotalVisibleMemorySize*1024)); Write-Output ('RDINV|disk='+$d.Free+'/'+($d.Used+$d.Free))"`

func runInventory(ctx context.Context, args []string) error {
	fs := newFlagSet("inventory", "[-t SELECTOR]... [-T FILE] [DEVICE...] [flags]")
	var cf connFlags
	cf.register(fs, false)
	var ff fleetFlags
	ff.register(fs, "time limit for collecting telemetry on each device (default 30s)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if ff.groupOutput {
		return usagef("--group-output is not supported by inventory")
	}
	if ff.outDir != "" {
		return usagef("--out-dir is not supported by inventory")
	}
	if len(pos) > 0 {
		ff.targets = append(ff.targets, pos...)
	}
	if !ff.active() {
		ff.targets = multiFlag{"all"}
	}
	if ff.timeout <= 0 {
		ff.timeout = 30 * time.Second
	}
	devs, err := ff.selectDevices(ctx, &cf)
	if err != nil {
		return err
	}
	return runFleetInventory(ctx, &cf, &ff, devs)
}

func runFleetInventory(ctx context.Context, cf *connFlags, ff *fleetFlags, devs []*fleetDevice) error {
	o := fleet.Options{
		Parallel:    max(ff.parallel, 1),
		Canary:      ff.canary,
		SkipOffline: ff.skipOffline,
		Retry:       max(ff.retry, 0),
		RetryDelay:  ff.retryDelay,
	}
	if s := strings.TrimSpace(ff.stopOnFail); s != "" {
		v, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		if err != nil || v < 0 || v > 100 {
			return usagef("--stop-on-fail takes a share like 20%%, not %q", s)
		}
		o.StopOnFail = max(v, 1e-9)
	}

	var unknown []*selector.Device
	for _, d := range devs {
		if d.sel.Online == nil {
			unknown = append(unknown, d.sel)
		}
	}
	cf.fillOnline(ctx, unknown)
	online := map[string]bool{}
	ts := make([]*rdclient.Target, len(devs))
	index := make(map[*rdclient.Target]int, len(devs))
	for i, d := range devs {
		ts[i], index[d.t.Target] = d.t.Target, i
		if d.sel.Online != nil {
			online[d.t.ID] = *d.sel.Online
		}
	}

	parsed := make([]inventoryResult, len(devs))
	var jsonMu sync.Mutex

	rs := fleet.Run(ctx, nil, ts, online, o,
		func(ctx context.Context, t *rdclient.Target) fleet.Result {
			i := index[t]
			d := devs[i]
			fr, inv := collectDeviceInventory(ctx, d, ff.timeout)
			parsed[i] = inv
			return fr
		},
		func(i int, r fleet.Result) {
			if ff.json {
				if ff.skipOffline && r.Status == rdclient.StatusOffline {
					return
				}
				ir := mergeInventoryResult(devs[i], parsed[i], r)
				jsonMu.Lock()
				b, _ := json.Marshal(ir)
				fleetStdout.Write(append(b, '\n'))
				jsonMu.Unlock()
			}
		},
	)

	var shown []inventoryResult
	for i, r := range rs {
		if ff.skipOffline && r.Status == rdclient.StatusOffline {
			continue
		}
		shown = append(shown, mergeInventoryResult(devs[i], parsed[i], r))
	}

	if !ff.json {
		printInventoryTable(fleetStdout, shown)
		if !cf.quiet {
			printInventoryErrors(fleetStderr, shown)
			printInventoryCounts(fleetStderr, shown)
		}
	}

	worst := 0
	for _, r := range shown {
		switch r.Status {
		case rdclient.StatusOK:
		case rdclient.StatusExitNonzero, rdclient.StatusError:
			worst = max(worst, exitFleetFailed)
		default:
			worst = exitFleetUnreachable
		}
	}
	if worst != 0 {
		return exitError{worst}
	}
	return nil
}

func collectDeviceInventory(ctx context.Context, d *fleetDevice, timeout time.Duration) (fleet.Result, inventoryResult) {
	var inv inventoryResult
	if err := requireGuess(d, caps.Terminal); err != nil {
		return failResult(err), inv
	}
	terms, err := d.t.client.Terminals(ctx, d.t.Target)
	if err != nil {
		return failResult(err), inv
	}
	defer terms.Close()

	pi := terms.PeerInfo()
	if err := caps.FromPeerInfo(pi, pb.ConnType_TERMINAL).Require(caps.Terminal); err != nil {
		return failResult(err), inv
	}
	osFamily := caps.ParseOS(pi.GetPlatform())
	cmd, ok := inventoryCmdFunc(osFamily)
	if !ok {
		return fleet.Result{
			Status: rdclient.StatusUnsupported,
			Err:    fmt.Sprintf("inventory is not supported on %s", osFamily),
		}, inv
	}

	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := terms.Run(ectx, term.ExecOptions{Command: cmd, MaxOutput: 64 << 10})
	var fr fleet.Result
	switch {
	case ctx.Err() != nil:
		fr.Status, fr.Err = rdclient.StatusCancelled, "cancelled"
	case res.TimedOut || err != nil && ectx.Err() != nil && ctx.Err() == nil:
		fr.Status, fr.Err = rdclient.StatusTimeout, fmt.Sprintf("the command did not finish within %s", timeout)
	case err != nil:
		fr = failResult(err)
	case res.ExitKnown && res.ExitCode != 0:
		code := res.ExitCode
		fr.ExitCode = &code
		fr.Status = rdclient.StatusExitNonzero
		fr.Err = fmt.Sprintf("inventory command exited with code %d", code)
	default:
		fr.Status = rdclient.StatusOK
		inv = parseInventoryOutput(res.Output, pi, osFamily)
	}
	return fr, inv
}

func mergeInventoryResult(d *fleetDevice, inv inventoryResult, r fleet.Result) inventoryResult {
	inv.ID = r.ID
	inv.Alias = r.Alias
	inv.Status = r.Status
	inv.Error = r.Err
	inv.Duration = r.Duration.Round(10 * time.Millisecond).Seconds()
	if r.Attempts > 1 {
		inv.Attempts = r.Attempts
	}
	inv.name = d.name()
	if inv.Platform == "" {
		inv.Platform = d.sel.Platform
	}
	if inv.OS == "" {
		if d.sel.OS != "" {
			inv.OS = d.sel.OS
		} else if inv.Platform != "" {
			if os := caps.ParseOS(inv.Platform); os != caps.OSUnknown {
				inv.OS = string(os)
			}
		}
	}
	if inv.Hostname == "" {
		inv.Hostname = d.sel.Hostname
	}
	return inv
}

// parseInventoryOutput extracts RDINV|key=value lines from command output
// and normalizes OS, platform, hostname, uptime, CPU, memory, and disk fields.
func parseInventoryOutput(output string, pi *pb.PeerInfo, osFamily caps.OS) inventoryResult {
	kv := map[string]string{}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if !strings.HasPrefix(line, inventoryPrefix) {
			continue
		}
		rest := strings.TrimPrefix(line, inventoryPrefix)
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if v != "" {
			kv[k] = v
		}
	}

	var inv inventoryResult
	if osFamily != caps.OSUnknown {
		inv.OS = string(osFamily)
	}

	// Platform: prefer distro/macOS version + arch when available.
	plat := kv["platform"]
	distro := kv["distro"]
	switch {
	case distro != "" && plat != "":
		fields := strings.Fields(plat)
		arch := fields[len(fields)-1]
		if !strings.Contains(distro, arch) {
			inv.Platform = distro + " (" + arch + ")"
		} else {
			inv.Platform = distro
		}
	case distro != "":
		inv.Platform = distro
	case plat != "":
		inv.Platform = plat
	case pi != nil && pi.GetPlatform() != "":
		inv.Platform = pi.GetPlatform()
	}
	if inv.OS == "" && inv.Platform != "" {
		if parsed := caps.ParseOS(inv.Platform); parsed != caps.OSUnknown {
			inv.OS = string(parsed)
		}
	}

	inv.Hostname = kv["hostname"]
	if inv.Hostname == "" && pi != nil {
		inv.Hostname = pi.GetHostname()
	}

	if secsStr, ok := kv["uptime_s"]; ok {
		if secs, err := strconv.ParseInt(secsStr, 10, 64); err == nil && secs >= 0 {
			inv.Uptime = formatDurationCompact(time.Duration(secs) * time.Second)
		}
	} else if up, ok := kv["uptime"]; ok {
		inv.Uptime = formatUptime(up)
	}

	inv.CPU = formatCPU(kv["cpu"], kv["load"])
	inv.Memory = formatBytePair(kv["mem"])
	inv.DiskFree = formatBytePair(kv["disk"])
	return inv
}

func formatCPU(cores, load string) string {
	cores = strings.TrimSpace(cores)
	load = strings.TrimSpace(load)
	if cores == "" && load == "" {
		return ""
	}
	var base string
	if cores != "" {
		base = cores + "c"
	}
	if load != "" {
		if base != "" {
			return fmt.Sprintf("%s (load %s)", base, load)
		}
		return "load " + load
	}
	return base
}

func formatBytePair(raw string) string {
	aStr, bStr, ok := strings.Cut(strings.TrimSpace(raw), "/")
	if !ok {
		return ""
	}
	a, errA := strconv.ParseInt(strings.TrimSpace(aStr), 10, 64)
	b, errB := strconv.ParseInt(strings.TrimSpace(bStr), 10, 64)
	if errA != nil || errB != nil || b <= 0 || a < 0 {
		return ""
	}
	return humanBytes(a) + " / " + humanBytes(b)
}

func formatDurationCompact(d time.Duration) string {
	totalMin := int64(d.Minutes())
	days := totalMin / (60 * 24)
	hours := (totalMin % (60 * 24)) / 60
	mins := totalMin % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm", mins)
	default:
		return fmt.Sprintf("%ds", int64(d.Seconds()))
	}
}

// formatUptime normalizes `uptime -p` and classic `uptime` output to a compact form.
func formatUptime(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Classic uptime: "20:30:01 up 14 days,  3:22,  1 user,  load average: ..."
	if idx := strings.Index(s, " up "); idx >= 0 {
		s = s[idx+4:]
	} else if strings.HasPrefix(s, "up ") {
		s = strings.TrimPrefix(s, "up ")
	}
	// Strip ", N user..." and ", load average..."
	if idx := strings.Index(s, " user"); idx >= 0 {
		if comma := strings.LastIndex(s[:idx], ","); comma >= 0 {
			s = s[:comma]
		}
	} else if idx := strings.Index(s, " load average"); idx >= 0 {
		if comma := strings.LastIndex(s[:idx], ","); comma >= 0 {
			s = s[:comma]
		}
	}
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), ","))

	// Parse `uptime -p` style: "2 weeks, 3 days, 4 hours, 5 minutes"
	if strings.Contains(s, "week") || strings.Contains(s, "hour") || strings.Contains(s, "minute") {
		var days, hours, mins int
		for _, part := range strings.Split(s, ",") {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) < 2 {
				continue
			}
			n, err := strconv.Atoi(fields[0])
			if err != nil {
				continue
			}
			unit := fields[1]
			switch {
			case strings.HasPrefix(unit, "year"):
				days += n * 365
			case strings.HasPrefix(unit, "week"):
				days += n * 7
			case strings.HasPrefix(unit, "day"):
				days += n
			case strings.HasPrefix(unit, "hour"):
				hours += n
			case strings.HasPrefix(unit, "min"):
				mins += n
			}
		}
		d := time.Duration(days)*24*time.Hour + time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute
		if d > 0 {
			return formatDurationCompact(d)
		}
	}

	// Parse classic "14 days, 3:22" or "3:22" or "45 min"
	var days, hours, mins int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.Contains(part, "day"):
			if fields := strings.Fields(part); len(fields) >= 1 {
				days, _ = strconv.Atoi(fields[0])
			}
		case strings.Contains(part, ":"):
			hStr, mStr, ok := strings.Cut(part, ":")
			if ok {
				hours, _ = strconv.Atoi(strings.TrimSpace(hStr))
				mins, _ = strconv.Atoi(strings.TrimSpace(mStr))
			}
		case strings.Contains(part, "min"):
			if fields := strings.Fields(part); len(fields) >= 1 {
				mins, _ = strconv.Atoi(fields[0])
			}
		}
	}
	d := time.Duration(days)*24*time.Hour + time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute
	if d > 0 {
		return formatDurationCompact(d)
	}
	return s
}

func printInventoryTable(out io.Writer, rs []inventoryResult) {
	if len(rs) == 0 {
		return
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tID\tSTATUS\tOS\tHOSTNAME\tUPTIME\tCPU\tMEMORY\tDISK FREE")
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return term.Sanitize(s)
	}
	for _, r := range rs {
		osCol := r.Platform
		if osCol == "" {
			osCol = r.OS
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			term.Sanitize(r.name),
			r.ID,
			r.Status,
			dash(osCol),
			dash(r.Hostname),
			dash(r.Uptime),
			dash(r.CPU),
			dash(r.Memory),
			dash(r.DiskFree),
		)
	}
	w.Flush()
}

func printInventoryErrors(out io.Writer, rs []inventoryResult) {
	for _, r := range rs {
		if r.Error != "" {
			fmt.Fprintf(out, "[%s] rdcli: %s\n", term.Sanitize(r.name), term.Sanitize(r.Error))
		}
	}
}

func printInventoryCounts(out io.Writer, rs []inventoryResult) {
	if len(rs) == 0 {
		return
	}
	counts := map[rdclient.Status]int{}
	var order []rdclient.Status
	for _, r := range rs {
		if counts[r.Status] == 0 {
			order = append(order, r.Status)
		}
		counts[r.Status]++
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].Severity() < order[j].Severity() })
	parts := make([]string, len(order))
	for i, s := range order {
		parts[i] = fmt.Sprintf("%d %s", counts[s], s)
	}
	fmt.Fprintf(out, "%d devices: %s\n", len(rs), strings.Join(parts, ", "))
}
