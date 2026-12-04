package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/peer"
)

// capability is what an MCP client may do on a device beyond reading.
type capability string

const (
	capRead    capability = "read" // list folders, read files, device info
	capExec    capability = "exec" // run commands
	capWrite   capability = "write"
	capForward capability = "forward"
	capScreen  capability = "screen" // screenshots: the screen may show anything
)

var allCaps = []capability{capRead, capExec, capWrite, capForward, capScreen}

type capSet map[capability]bool

func (c capSet) list() []string {
	var out []string
	for _, k := range allCaps {
		if c[k] {
			out = append(out, string(k))
		}
	}
	return out
}

// mcpPolicy is the device allowlist of rdcli mcp. A device that is not
// listed (and no "*") is refused everything; a listed one may read, and
// do what its entry names on top.
type mcpPolicy struct {
	devices map[string]capSet // by normalized id
	any     capSet            // "*"
}

// parseAllow reads --allow entries: DEVICE[=CAP,CAP...], DEVICE an id, an
// alias from the config, or "*" for every device; CAP exec, write,
// forward, screen, read, or all.
func parseAllow(entries []string, cfg *config.Config) (*mcpPolicy, error) {
	p := &mcpPolicy{devices: map[string]capSet{}}
	for _, e := range entries {
		for _, item := range splitAllow(e) {
			dev, capsStr, _ := strings.Cut(item, "=")
			dev = strings.TrimSpace(dev)
			if dev == "" {
				return nil, fmt.Errorf("--allow %q: no device", item)
			}
			caps := capSet{capRead: true}
			for _, c := range strings.Split(capsStr, ",") {
				c = strings.ToLower(strings.TrimSpace(c))
				switch capability(c) {
				case "":
				case capRead, capExec, capWrite, capForward, capScreen:
					caps[capability(c)] = true
				case "all":
					for _, k := range allCaps {
						caps[k] = true
					}
				default:
					return nil, fmt.Errorf("--allow %q: unknown capability %q (exec, write, forward, screen, all)", item, c)
				}
			}
			var dst capSet
			if dev == "*" {
				if p.any == nil {
					p.any = capSet{}
				}
				dst = p.any
			} else {
				id, _ := cfg.ResolvePeer(dev)
				id = peer.NormalizeID(id)
				if p.devices[id] == nil {
					p.devices[id] = capSet{}
				}
				dst = p.devices[id]
			}
			for k := range caps {
				dst[k] = true
			}
		}
	}
	return p, nil
}

// splitAllow splits "a=exec,write;b" lists: one --allow can carry several
// devices, separated by ";" (an id may contain spaces: "123 456 789").
func splitAllow(s string) []string {
	var out []string
	for _, e := range strings.Split(s, ";") {
		if strings.TrimSpace(e) != "" {
			out = append(out, e)
		}
	}
	return out
}

// caps returns what the policy grants on a device (nil: nothing).
func (p *mcpPolicy) caps(id string) capSet {
	out := capSet{}
	for k := range p.any {
		out[k] = true
	}
	for k := range p.devices[id] {
		out[k] = true
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// anyGrants reports whether some device may use c (tools of capabilities
// nobody has are not offered at all).
func (p *mcpPolicy) anyGrants(c capability) bool {
	if p.any[c] {
		return true
	}
	for _, s := range p.devices {
		if s[c] {
			return true
		}
	}
	return false
}

// empty: nothing is allowed.
func (p *mcpPolicy) empty() bool { return len(p.devices) == 0 && len(p.any) == 0 }

func (p *mcpPolicy) describe() string {
	var parts []string
	if p.any != nil {
		parts = append(parts, "*="+strings.Join(p.any.list(), ","))
	}
	ids := make([]string, 0, len(p.devices))
	for id := range p.devices {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		parts = append(parts, id+"="+strings.Join(p.devices[id].list(), ","))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, " ")
}

// permissionError is a refusal by the policy.
type permissionError struct {
	device string
	cap    capability
}

func (e *permissionError) Error() string {
	if e.cap == capRead {
		return fmt.Sprintf("device %s is not allowed: rdcli mcp was started without --allow for it", e.device)
	}
	return fmt.Sprintf("%s is not allowed on device %s: it needs --allow %s=%s in the rdcli mcp command line", e.cap, e.device, e.device, e.cap)
}

// check refuses c on a device the policy does not grant it for.
func (p *mcpPolicy) check(id string, c capability) error {
	caps := p.caps(id)
	if caps == nil {
		return &permissionError{device: id, cap: capRead}
	}
	if !caps[c] {
		return &permissionError{device: id, cap: c}
	}
	return nil
}
