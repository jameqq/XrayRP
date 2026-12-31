//go:build linux

package hysteria2

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var hopLock sync.Mutex
var rangeText = regexp.MustCompile(`^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$`)
var redirect = regexp.MustCompile(`udp dport ([0-9]+)(?:-([0-9]+))? .*?(?:redirect|dnat)`)

func checkedRanges(base uint16, s string) ([]portHopRule, bool) {
	if len(s) > 384 || base == 0 {
		return nil, false
	}
	var rules []portHopRule
	for _, v := range strings.Split(s, ",") {
		if !rangeText.MatchString(v) {
			return nil, false
		}
		a, b, has := strings.Cut(v, "-")
		start, _ := strconv.Atoi(a)
		end := start
		if has {
			end, _ = strconv.Atoi(b)
		}
		if start > end || end > 65535 {
			return nil, false
		}
		if start == int(base) && end == start {
			continue
		}
		if start < 1024 {
			return nil, false
		}
		for _, r := range rules {
			if int(r.FromPortStart) <= end && int(r.FromPortEnd) >= start {
				return nil, false
			}
		}
		rules = append(rules, buildPortHopRules(base, v)...)
	}
	return rules, len(rules) > 0 && len(rules) <= 32
}
func nft(input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "nft", args...)
	c.Stdin = strings.NewReader(input)
	b, e := c.Output()
	return string(b), e
}
func occupied(rules []portHopRule) bool {
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			if strings.HasSuffix(path, "6") && os.IsNotExist(err) {
				continue
			}
			return true
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "07" {
				continue
			}
			_, p, _ := strings.Cut(fields[1], ":")
			port, _ := strconv.ParseUint(p, 16, 16)
			for _, r := range rules {
				if uint16(port) >= r.FromPortStart && uint16(port) <= r.FromPortEnd {
					return true
				}
			}
		}
	}
	return false
}

// Use a dedicated, marked IPv4 NAT table. Never modify someone else's chains.
func syncHops(id int, base uint16, ports string) bool {
	hopLock.Lock()
	defer hopLock.Unlock()
	if id <= 0 {
		return false
	}
	name := fmt.Sprintf("xrayrp_hy2_%d", id)
	text, err := nft("", "-n", "list", "ruleset")
	if err != nil {
		return false
	}
	marker := "table ip " + name + " {"
	batch := ""
	if i := strings.Index(text, marker); i >= 0 {
		j := strings.Index(text[i:], "\n}")
		if j < 0 {
			return false
		}
		if !strings.Contains(text[i:i+j], "chain xrayrp_managed {") {
			return false
		}
		text = text[:i] + text[i+j+2:]
		batch = "delete table ip " + name + "\n"
	}
	if ports != "" {
		rules, ok := checkedRanges(base, ports)
		if !ok || occupied(rules) {
			return false
		}
		for _, v := range redirect.FindAllStringSubmatch(text, -1) {
			start, _ := strconv.Atoi(v[1])
			end := start
			if v[2] != "" {
				end, _ = strconv.Atoi(v[2])
			}
			for _, r := range rules {
				if int(r.FromPortStart) <= end && int(r.FromPortEnd) >= start {
					return false
				}
			}
		}
		batch += "add table ip " + name + "\nadd chain ip " + name + " xrayrp_managed { type nat hook prerouting priority dstnat; policy accept; }\n"
		for _, r := range rules {
			p := fmt.Sprint(r.FromPortStart)
			if r.FromPortEnd != r.FromPortStart {
				p += fmt.Sprintf("-%d", r.FromPortEnd)
			}
			batch += fmt.Sprintf("add rule ip %s xrayrp_managed fib daddr type local udp dport %s redirect to :%d\n", name, p, base)
		}
	}
	if batch == "" {
		return true
	}
	_, err = nft(batch, "-f", "-")
	return err == nil
}
