package anytls

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common/auth"
)

func naiveUser(uuid string) option.AnyTLSUser {
	derive := func(label string) string {
		h := hmac.New(sha256.New, []byte(uuid))
		h.Write([]byte("metron/naive/" + label))
		return hex.EncodeToString(h.Sum(nil))
	}
	return option.AnyTLSUser{Name: derive("name")[:24], Password: derive("password")}
}

// Keep the TLS listener alive when the panel rotates credentials. Sing-box
// handles CONNECT, authentication, padding, routing and connection accounting.
type naiveListener struct {
	inbound.Adapter
	ctx     context.Context
	router  adapter.Router
	logger  log.ContextLogger
	address string
	cert    tls.Certificate
	handler atomic.Pointer[naive.Inbound]
}

func newNaiveListener(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.NaiveInboundOptions) (adapter.Inbound, error) {
	cert, err := tls.LoadX509KeyPair(o.TLS.CertificatePath, o.TLS.KeyPath)
	if err != nil {
		return nil, err
	}
	n := &naiveListener{Adapter: inbound.NewAdapter("naive", tag), ctx: ctx, router: r, logger: l, cert: cert, address: net.JoinHostPort(netip.Addr(*o.Listen).String(), fmt.Sprint(o.ListenPort))}
	return n, n.replaceUsers(o.Users)
}
func (n *naiveListener) replaceUsers(users []auth.User) error {
	if len(users) == 0 {
		n.handler.Store(nil)
		return nil
	}
	h, err := naive.NewInbound(n.ctx, n.router, n.logger, n.Tag(), option.NaiveInboundOptions{Network: "tcp", Users: users})
	if err != nil {
		return err
	}
	n.handler.Store(h.(*naive.Inbound))
	return nil
}
func naiveAccounts(users []option.AnyTLSUser) []auth.User {
	a := make([]auth.User, len(users))
	for i, u := range users {
		a[i] = auth.User{Username: u.Name, Password: u.Password}
	}
	return a
}
func (n *naiveListener) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	ln, err := net.Listen("tcp", n.address)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: n, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{n.cert}}}
	scope.Add(srv.Close)
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			n.logger.Error(err)
		}
	}()
	return nil
}
func (n *naiveListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := n.handler.Load()
	if h == nil || r.ProtoMajor != 2 || r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	// Peer addresses, not client supplied forwarding headers, drive device limits.
	for _, k := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP"} {
		r.Header.Del(k)
	}
	h.ServeHTTP(w, r)
}
func (s *AnyTLSService) refreshNaive() error {
	if s.box == nil {
		return fmt.Errorf("NaiveProxy not running")
	}
	i, _ := s.box.Inbound().Get(s.inboundTag)
	n, ok := i.(*naiveListener)
	if !ok {
		return fmt.Errorf("NaiveProxy listener not found")
	}
	if err := n.replaceUsers(naiveAccounts(s.authUsers)); err != nil {
		return err
	}
	var revoked []*connCounter
	s.mu.RLock()
	for c := range s.activeNaive {
		if _, ok := s.users[c.user]; !ok {
			revoked = append(revoked, c)
		}
	}
	s.mu.RUnlock()
	for _, c := range revoked {
		_ = c.Close()
	}
	return nil
}
