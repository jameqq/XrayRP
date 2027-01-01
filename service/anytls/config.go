package anytls

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/Mtoly/XrayRP/common/mylego"
)

func (s *AnyTLSService) buildSingBox() (*box.Box, string, error) {
	listenIP := s.config.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr, err := netip.ParseAddr(listenIP)
	if err != nil {
		return nil, "", fmt.Errorf("invalid ListenIP %s: %w", listenIP, err)
	}
	port := s.nodeInfo.Port
	if port == 0 {
		return nil, "", fmt.Errorf("invalid port 0")
	}

	certFile, keyFile, err := getOrIssueCert(s.config.CertConfig)
	if err != nil {
		return nil, "", err
	}

	ctx := context.Background()
	registry := include.InboundRegistry()
	if s.naive {
		inbound.Register(registry, "metron-naive", newNaiveListener)
	}
	ctx = box.Context(ctx, registry, include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())

	opts := option.Options{
		Log: &option.LogOptions{
			Level:     "warn",
			Timestamp: true,
		},
	}

	listen := option.ListenOptions{
		Listen:     (*badoption.Addr)(&addr),
		ListenPort: uint16(port),
	}

	tlsOpt := &option.InboundTLSOptions{
		Enabled:         true,
		CertificatePath: certFile,
		KeyPath:         keyFile,
	}

	padding := []string{}
	if s.nodeInfo.AnyTLSConfig != nil && len(s.nodeInfo.AnyTLSConfig.PaddingScheme) > 0 {
		padding = s.nodeInfo.AnyTLSConfig.PaddingScheme
	}

	s.mu.RLock()
	users := make([]option.AnyTLSUser, len(s.authUsers))
	copy(users, s.authUsers)
	s.mu.RUnlock()

	inOpts := &option.AnyTLSInboundOptions{
		ListenOptions: listen,
		Users:         users,
		PaddingScheme: padding,
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: tlsOpt,
		},
	}

	opts.Inbounds = []option.Inbound{
		{
			Type:    "anytls",
			Tag:     s.inboundTag,
			Options: inOpts,
		},
	}
	if s.naive {
		opts.Inbounds[0] = option.Inbound{Type: "metron-naive", Tag: s.inboundTag, Options: &option.NaiveInboundOptions{Network: option.NetworkList(s.nodeInfo.TransportProtocol), ListenOptions: listen, Users: naiveAccounts(users), InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: tlsOpt}}}
	}
	if s.masque {
		server := &option.MASQUEServerEndpointOptions{
			ListenOptions:              listen,
			MASQUEEndpointOptions:      option.MASQUEEndpointOptions{MTU: 1280},
			Address:                    []netip.Prefix{netip.MustParsePrefix("10.85.0.1/16")},
			Version:                    []int{3},
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: tlsOpt},
		}
		if s.nodeInfo.TransportProtocol == "tcp" {
			if !strings.Contains(","+os.Getenv("GODEBUG")+",", ",http2xconnect=1,") {
				return nil, "", fmt.Errorf("MASQUE HTTP/2 requires GODEBUG=http2xconnect=1 at process startup")
			}
			server.Version = []int{2}
		}
		for _, u := range users {
			server.Users = append(server.Users, option.MASQUEServerUser{VPNServerUser: option.VPNServerUser{Username: u.Name, Password: u.Password}})
		}
		opts.Inbounds = nil
		if len(server.Users) != 0 {
			opts.Endpoints = []option.Endpoint{{Type: "masque-server", Tag: s.inboundTag, Options: server}}
		}
	}
	opts.Outbounds = []option.Outbound{
		{
			Type:    "direct",
			Tag:     "direct",
			Options: &option.DirectOutboundOptions{},
		},
	}

	boxInstance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, "", err
	}

	if s.naive {
		if i, ok := boxInstance.Inbound().Get(s.inboundTag); ok {
			s.naiveExpires.Store(i.(*naiveListener).expires)
		}
	}
	tracker := &anyTLSTracker{svc: s}
	boxInstance.Router().AppendTracker(tracker)

	return boxInstance, s.inboundTag, nil
}

func getOrIssueCert(certConfig *mylego.CertConfig) (string, string, error) {
	if certConfig == nil {
		return "", "", fmt.Errorf("CertConfig is nil")
	}
	switch certConfig.CertMode {
	case "file":
		if certConfig.CertFile == "" || certConfig.KeyFile == "" {
			return "", "", fmt.Errorf("cert file path or key file path not exist")
		}
		return certConfig.CertFile, certConfig.KeyFile, nil
	case "dns":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		return lego.DNSCert()
	case "http", "tls":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		return lego.HTTPCert()
	default:
		return "", "", fmt.Errorf("unsupported certmode: %s", certConfig.CertMode)
	}
}

// certMonitor checks and renews the AnyTLS certificate when needed. When a
// renewal actually happens (ok == true), the AnyTLS sing-box instance is
// hot-reloaded so the new certificate is picked up without restarting the
// whole XrayR process.
func (s *AnyTLSService) certMonitor() error {
	if s.config == nil || s.config.CertConfig == nil {
		return nil
	}

	if !s.nodeInfo.EnableTLS {
		return nil
	}

	switch s.config.CertConfig.CertMode {
	case "file":
		if s.naive {
			if err := s.refreshNaiveCertificate(); err != nil {
				s.logger.Warnf("NaiveProxy keeping last certificate: %v", err)
			}
		}
	case "dns", "http", "tls":
		lego, err := mylego.New(s.config.CertConfig)
		if err != nil {
			s.logger.Print(err)
			return nil
		}
		certPath, keyPath, ok, err := lego.RenewCert()
		if err != nil {
			s.logger.Print(err)
			return nil
		}
		if ok {
			s.logger.Infof("AnyTLS certificate renewed for %s, reloading node (cert=%s, key=%s)", s.config.CertConfig.CertDomain, certPath, keyPath)
			if err := s.reloadNode(s.nodeInfo); err != nil {
				s.logger.Printf("AnyTLS certificate reload failed: %v", err)
			}
		}
	}

	return nil
}
