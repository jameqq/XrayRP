package anytls

import (
	"context"
	"fmt"
	"io"
	"net"

	ratelimit "github.com/Mtoly/XrayRP/common/limiter"
	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

type connCounter struct {
	protocol int
	net.Conn
	svc     *AnyTLSService
	user    string
	blocked bool
	limiter *rate.Limiter
	host    string
}

// Transport totals are diagnostic only. The user ledger receives each byte once.
func (c *connCounter) count(up, down int64) {
	c.svc.addTraffic(c.user, up, down)
	switch c.protocol {
	case 2:
		c.svc.naiveH2.Add(uint64(up + down))
	case 3:
		c.svc.naiveH3.Add(uint64(up + down))
	}
}
func (c *connCounter) Read(p []byte) (int, error) {
	if c.blocked {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(p)
	if n > 0 && c.svc != nil {
		c.count(int64(n), 0)
		// Re-add IP to onlineIPs on every traffic event
		// This ensures active connections are tracked even after collectUsage() clears the maps
		c.svc.updateOnlineIP(c.user, c.Conn.RemoteAddr())
		if c.limiter != nil {
			_ = ratelimit.WaitN(context.Background(), c.limiter, n)
		}
	}
	return n, err
}

func (c *connCounter) Write(p []byte) (int, error) {
	if c.blocked {
		return 0, io.EOF
	}
	n, err := c.Conn.Write(p)
	if n > 0 && c.svc != nil {
		c.count(0, int64(n))
		// Re-add IP to onlineIPs on every traffic event
		// This ensures active connections are tracked even after collectUsage() clears the maps
		c.svc.updateOnlineIP(c.user, c.Conn.RemoteAddr())
		if c.limiter != nil {
			_ = ratelimit.WaitN(context.Background(), c.limiter, n)
		}
	}
	return n, err
}

func (c *connCounter) Close() error {
	if c.svc != nil && c.user != "" {
		remote := ""
		if addr := c.Conn.RemoteAddr(); addr != nil {
			remote = addr.String()
		}
		host := remote
		if host != "" {
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
		}

		c.svc.mu.Lock()
		if c.svc.naive || c.svc.masque {
			delete(c.svc.activeNaive, c)
			host = c.host
			for other := range c.svc.activeNaive {
				if other.user == c.user && other.host == host {
					c.svc.mu.Unlock()
					return c.Conn.Close()
				}
			}
		}
		if ips, ok := c.svc.onlineIPs[c.user]; ok && host != "" {
			delete(ips, host)
			if len(ips) == 0 {
				delete(c.svc.onlineIPs, c.user)
			}
		}
		// Also remove from ipLastActive
		if activeMap, ok := c.svc.ipLastActive[c.user]; ok && host != "" {
			delete(activeMap, host)
			if len(activeMap) == 0 {
				delete(c.svc.ipLastActive, c.user)
			}
		}
		c.svc.mu.Unlock()
	}
	return c.Conn.Close()
}

type packetConnCounter struct {
	N.PacketConn
	limiter *rate.Limiter
	svc     *AnyTLSService
	user    string
	host    string
	blocked bool
}

// Preserve the tunnel writer's IP/UDP header reservation through the accounting wrapper.
func (c *packetConnCounter) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *packetConnCounter) RearHeadroom() int  { return N.CalculateRearHeadroom(c.PacketConn) }

func (c *packetConnCounter) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.blocked {
		return M.Socksaddr{}, io.EOF
	}
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err == nil && c.svc != nil {
		if c.limiter != nil {
			_ = ratelimit.WaitN(context.Background(), c.limiter, buffer.Len())
		}
		c.svc.addTraffic(c.user, int64(buffer.Len()), 0)
		c.svc.updateOnlineIPSimple(c.user, c.host)
	}
	return destination, err
}

func (c *packetConnCounter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.blocked {
		buffer.Release()
		return io.EOF
	}
	n := buffer.Len()
	if c.limiter != nil {
		_ = ratelimit.WaitN(context.Background(), c.limiter, n)
	}
	err := c.PacketConn.WritePacket(buffer, destination)
	if err == nil && c.svc != nil {
		c.svc.addTraffic(c.user, 0, int64(n))
		c.svc.updateOnlineIPSimple(c.user, c.host)
	}
	return err
}

func (c *packetConnCounter) Close() error {
	if c.svc != nil && c.user != "" && c.host != "" {
		c.svc.mu.Lock()
		if ips, ok := c.svc.onlineIPs[c.user]; ok {
			delete(ips, c.host)
			if len(ips) == 0 {
				delete(c.svc.onlineIPs, c.user)
			}
		}
		// Also remove from ipLastActive
		if activeMap, ok := c.svc.ipLastActive[c.user]; ok {
			delete(activeMap, c.host)
			if len(activeMap) == 0 {
				delete(c.svc.ipLastActive, c.user)
			}
		}
		c.svc.mu.Unlock()
	}
	return c.PacketConn.Close()
}

type anyTLSTracker struct {
	svc *AnyTLSService
}

var _ adapter.ConnectionTracker = (*anyTLSTracker)(nil)

func (t *anyTLSTracker) ModeList() []string { return nil }

func (t *anyTLSTracker) RoutedConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if t.svc == nil {
		return conn
	}
	if m.User == "" {
		if t.svc.naive || t.svc.masque {
			_ = conn.Close()
		}
		return conn
	}

	remote := ""
	if m.Source.Addr.IsValid() {
		remote = m.Source.Addr.String()
	}

	var (
		userRec userRecord
		ok      bool
	)
	t.svc.mu.RLock()
	userRec, ok = t.svc.users[m.User]
	t.svc.mu.RUnlock()

	dest := m.Domain
	if dest == "" {
		dest = m.Destination.String()
	}

	fields := log.Fields{
		"remote": remote,
	}
	if dest != "" {
		fields["dest"] = dest
	}
	if ok {
		fields["uid"] = userRec.UID
	}

	// Access log: only expose UID, not email.
	nodeTag := t.svc.tag
	if ok {
		t.svc.logger.Infof("from %s accepted tcp:%s [%s] uid: %d",
			remote, dest, nodeTag, userRec.UID)
	} else {
		t.svc.logger.Infof("from %s accepted tcp:%s [%s]",
			remote, dest, nodeTag)
	}

	blocked := t.svc.masque && !ok

	// Audit check: if a rule hits, mark this connection as blocked and close it.
	if ok && dest != "" && t.svc.rules != nil {
		userKey := fmt.Sprintf("%d", userRec.UID)
		srcIP := remote
		if h, _, err := net.SplitHostPort(srcIP); err == nil {
			srcIP = h
		}
		if t.svc.rules.Detect(t.svc.tag, dest, userKey, srcIP) {
			t.svc.logger.WithFields(fields).Warn("AnyTLS audit rule hit, closing connection")
			blocked = true
		}
	}

	// Device limit check (only if not already blocked by audit).
	if !blocked && !t.svc.allowConnection(m.User, remote) {
		// allowConnection already logs a warning when device limit is exceeded.
		blocked = true
	}

	if blocked {
		_ = conn.Close()
		return &connCounter{Conn: conn, svc: t.svc, user: m.User, blocked: true}
	}

	c := &connCounter{Conn: conn, svc: t.svc, user: m.User, host: remote}
	if t.svc.naive || t.svc.masque {
		c.protocol, _ = ctx.Value(naiveProtocol{}).(int)
		t.svc.mu.Lock()
		_, allowed := t.svc.users[m.User]
		if allowed {
			t.svc.activeNaive[c] = struct{}{}
			c.limiter = t.svc.rateLimiters[m.User]
		}
		t.svc.mu.Unlock()
		if !allowed {
			c.blocked = true
			_ = conn.Close()
		}
	}
	return c
}

func (t *anyTLSTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if t.svc != nil && t.svc.naive {
		_ = conn.Close()
		return &packetConnCounter{PacketConn: conn, blocked: true}
	}
	if t.svc == nil {
		return conn
	}
	if m.User == "" {
		if t.svc.naive || t.svc.masque {
			_ = conn.Close()
		}
		return conn
	}

	remote := ""
	if m.Source.Addr.IsValid() {
		remote = m.Source.Addr.String()
	}

	host := remote
	if host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}

	var (
		userRec userRecord
		ok      bool
	)
	t.svc.mu.RLock()
	userRec, ok = t.svc.users[m.User]
	t.svc.mu.RUnlock()

	dest := m.Domain
	if dest == "" {
		dest = m.Destination.String()
	}

	fields := log.Fields{
		"remote": remote,
	}
	if dest != "" {
		fields["dest"] = dest
	}
	if ok {
		fields["uid"] = userRec.UID
	}

	nodeTag := t.svc.tag
	if ok {
		t.svc.logger.Infof("from %s accepted udp:%s [%s] uid: %d",
			remote, dest, nodeTag, userRec.UID)
	} else {
		t.svc.logger.Infof("from %s accepted udp:%s [%s]",
			remote, dest, nodeTag)
	}

	blocked := t.svc.masque && !ok

	// Audit check for UDP: if a rule hits, block this logical session.
	if ok && dest != "" && t.svc.rules != nil {
		userKey := fmt.Sprintf("%d", userRec.UID)
		srcIP := host
		if t.svc.rules.Detect(t.svc.tag, dest, userKey, srcIP) {
			t.svc.logger.WithFields(fields).Warn("AnyTLS audit rule hit on UDP, closing connection")
			blocked = true
		}
	}

	// Device limit check (only if not already blocked by audit).
	if !blocked && !t.svc.allowConnection(m.User, remote) {
		// allowConnection already logs a warning when device limit is exceeded.
		blocked = true
	}

	if blocked {
		_ = conn.Close()
		return &packetConnCounter{PacketConn: conn, svc: t.svc, user: m.User, host: host, blocked: true}
	}

	pc := &packetConnCounter{PacketConn: conn, svc: t.svc, user: m.User, host: host}
	if t.svc.masque {
		t.svc.mu.RLock()
		pc.limiter = t.svc.rateLimiters[m.User]
		t.svc.mu.RUnlock()
	}
	return pc
}

// RoutedFlow handles TUN flows; this service uses connection and packet tracking.
func (t *anyTLSTracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}
