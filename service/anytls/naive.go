package anytls

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common/auth"
)

func naiveUser(uuid string) option.AnyTLSUser {
	return endpointUser("naive", uuid)
}

func endpointUser(protocol, uuid string) option.AnyTLSUser {
	derive := func(label string) string {
		h := hmac.New(sha256.New, []byte(uuid))
		h.Write([]byte("metron/" + protocol + "/" + label))
		return hex.EncodeToString(h.Sum(nil))
	}
	return option.AnyTLSUser{Name: derive("name")[:24], Password: derive("password")}
}

// Keep the TLS listener alive when the panel rotates credentials. Sing-box
// handles CONNECT, authentication, padding, routing and connection accounting.
type naiveListener struct {
	network option.NetworkList
	expires int64
	inbound.Adapter
	ctx     context.Context
	router  adapter.Router
	logger  log.ContextLogger
	address string
	cert    atomic.Pointer[tls.Certificate]
	handler atomic.Pointer[naive.Inbound]
}

func newNaiveListener(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.NaiveInboundOptions) (adapter.Inbound, error) {
	cert, err := tls.LoadX509KeyPair(o.TLS.CertificatePath, o.TLS.KeyPath)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	n := &naiveListener{expires: leaf.NotAfter.Unix(), network: o.Network, Adapter: inbound.NewAdapter("naive", tag), ctx: ctx, router: r, logger: l, address: net.JoinHostPort(netip.Addr(*o.Listen).String(), fmt.Sprint(o.ListenPort))}
	n.cert.Store(&cert)
	return n, n.replaceUsers(o.Users)
}
func (n *naiveListener) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return n.cert.Load(), nil
}

// Switch both H2 and H3 atomically only after checking the replacement pair.
func (s *AnyTLSService) refreshNaiveCertificate() error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.box == nil {
		return nil
	}
	cfg := s.config.CertConfig
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("NaiveProxy certificate is outside its validity period")
	}
	name := s.nodeInfo.SNI
	if name == "" {
		name = s.nodeInfo.Host
	}
	if name != "" {
		if err := leaf.VerifyHostname(name); err != nil {
			return err
		}
	}
	i, ok := s.box.Inbound().Get(s.inboundTag)
	if !ok {
		return errors.New("NaiveProxy listener not found")
	}
	i.(*naiveListener).cert.Store(&cert)
	s.naiveExpires.Store(leaf.NotAfter.Unix())
	return nil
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
	if n.network == "udp" || n.network == "tcp\nudp" {
		udp, err := net.ListenPacket("udp", n.address)
		if err != nil {
			return fmt.Errorf("NaiveProxy HTTP/3 listen: %w", err)
		}
		srv := &http3.Server{Handler: n, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: n.certificate}}
		scope.Add(udp.Close)
		scope.Add(srv.Close)
		go func() {
			if err := srv.Serve(udp); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				n.logger.Error(err)
			}
		}()
	}
	if n.network == "udp" {
		return nil
	}
	ln, err := net.Listen("tcp", n.address)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: n, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: n.certificate}}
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
	if h == nil || (r.ProtoMajor != 2 && r.ProtoMajor != 3) || r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	// Peer addresses, not client supplied forwarding headers, drive device limits.
	for _, k := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP"} {
		r.Header.Del(k)
	}
	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), naiveProtocol{}, r.ProtoMajor)))
}

type naiveProtocol struct{}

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
