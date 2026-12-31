package controller

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"github.com/Mtoly/XrayRP/api"
	"net"
	"strings"
	"time"
)

// Only the configured REALITY target is checked. Never transmit its address or private data.
func addTargetProfile(p *api.VlessProfile, n *api.NodeInfo) {
	r := n.REALITYConfig
	p.Names = r.ServerNames
	for _, sid := range r.ShortIds {
		p.ShortHashes = append(p.ShortHashes, fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(sid)))))
	}
	if len(r.ServerNames) == 0 || r.ProxyProtocolVer != 0 {
		return
	}
	if _, _, err := net.SplitHostPort(r.Dest); err != nil {
		return
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", r.Dest, &tls.Config{
		ServerName: r.ServerNames[0], MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		p.Target = "failed"
		return
	}
	defer c.Close()
	p.Target = "ok"
	p.CertExpires = c.ConnectionState().PeerCertificates[0].NotAfter.Unix()
}
