package controller

import (
	"github.com/Mtoly/XrayRP/api"
	"testing"
)

func TestVlessProfile(t *testing.T) {
	c := &Controller{nodeInfo: &api.NodeInfo{NodeType: "Vless", TransportProtocol: "xhttp", VlessFlow: "xtls-rprx-vision"}, config: &Config{}}
	if p := c.vlessProfile(); p.Vision || p.Encrypted || p.Transport != "xhttp" {
		t.Fatal(p)
	}
	c.config.VlessDecryption = testVlessDecryption
	if p := c.vlessProfile(); !p.Vision || !p.Encrypted {
		t.Fatal(p)
	}
	c.nodeInfo.NodeType = "Trojan"
	if c.vlessProfile() != nil {
		t.Fatal("unexpected VLESS profile")
	}
}

func TestRealityActive(t *testing.T) {
	n := &api.NodeInfo{EnableTLS: true}
	if usesReality(n) {
		t.Fatal("ordinary TLS")
	}
	n.EnableREALITY = true
	if usesReality(n) {
		t.Fatal("missing config")
	}
	n.REALITYConfig = &api.REALITYConfig{Dest: "test:443"}
	if usesReality(n) {
		t.Fatal("missing key")
	}
	n.REALITYConfig.PrivateKey = "fixture"
	if !usesReality(n) {
		t.Fatal("active REALITY")
	}
	n.EnableREALITY = false
	if usesReality(n) {
		t.Fatal("disabled")
	}
}
