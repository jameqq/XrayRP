//go:build linux

package hysteria2

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestManagedHopping(t *testing.T) {
	for _, bad := range []string{"22", "0", "65536", "20000-10000", "12000,12000", "2000;flush", "443"} {
		if _, ok := checkedRanges(443, bad); ok {
			t.Fatal(bad)
		}
	}
	if _, ok := checkedRanges(443, "443,25001-25005,27000"); !ok {
		t.Fatal("port range")
	}
	if os.Getenv("XRAYRP_ISOLATED_NFT_TEST") != "yes" {
		return
	}
	const id = 97133
	defer syncHops(id, 24443, "")
	if !syncHops(id, 24443, "25001-25005") {
		t.Fatal("add")
	}
	if !syncHops(id, 24443, "25001-25005") {
		t.Fatal("repeat")
	}
	if syncHops(id+1, 24444, "25004-25007") {
		t.Fatal("overlap")
	}
	if !syncHops(id, 24443, "25011-25015") {
		t.Fatal("change")
	}
	s, e := exec.Command("nft", "list", "ruleset").Output()
	if e != nil || strings.Contains(string(s), "25001") || !strings.Contains(string(s), "25011-25015") {
		t.Fatal("reload")
	}
	c, e := net.ListenPacket("udp4", ":25021")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if syncHops(id, 24443, "25021") {
		t.Fatal("occupied")
	}
	if !syncHops(id, 24443, "") {
		t.Fatal("cleanup")
	}
}
