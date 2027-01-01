package anytls

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/mylego"
	"github.com/Mtoly/XrayRP/service/controller"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

type masqueAPI struct{ api.API }

func (masqueAPI) Describe() api.ClientInfo { return api.ClientInfo{NodeType: "MASQUE"} }

func TestMasqueRotation(t *testing.T) {
	s := New(masqueAPI{}, nil)
	users := []api.UserInfo{{UID: 42, UUID: "old", SpeedLimit: 4096}, {}}
	s.syncUsers(&users)
	if len(s.authUsers) != 1 || s.authUsers[0] == naiveUser("old") {
		t.Fatal("credentials")
	}
	name := s.authUsers[0].Name
	s.addTraffic(name, 10, 20)
	s.syncUsers(&[]api.UserInfo{})
	rows, _, _ := s.collectUsage()
	if len(rows) != 1 || rows[0].UID != 42 || rows[0].Upload != 10 || len(s.authUsers) != 0 || s.allowConnection(name, "192.0.2.1") {
		t.Fatal("revocation")
	}
	if rows, _, _ := s.collectUsage(); len(rows) != 0 {
		t.Fatal("duplicate")
	}
}

// Run only in an isolated network namespace with disposable TLS fixtures.
func TestMasqueTunnel(t *testing.T) {
	dir := os.Getenv("MASQUE_FIXTURES")
	if dir == "" {
		t.Skip("isolated fixtures required")
	}
	for _, v := range []int{2, 3} {
		t.Run(map[int]string{2: "H2", 3: "H3"}[v], func(t *testing.T) {
			cert := dir + "/cert.pem"
			s := New(masqueAPI{}, &controller.Config{ListenIP: "127.0.0.1", CertConfig: &mylego.CertConfig{CertMode: "file", CertFile: cert, KeyFile: dir + "/key.pem"}})
			s.nodeInfo = &api.NodeInfo{NodeType: "MASQUE", Port: 18443, TransportProtocol: map[int]string{2: "tcp", 3: "udp"}[v]}
			s.inboundTag = "test"
			s.syncUsers(&[]api.UserInfo{{UID: 42, UUID: "00000000-0000-4000-8000-000000000001"}})
			external := os.Getenv("MASQUE_TEST_EXTERNAL") == "1"
			if !external {
				server, _, err := s.buildSingBox()
				if err != nil {
					t.Fatal(err)
				}
				if err = server.Start(); err != nil {
					t.Fatal(err)
				}
				defer server.Close()
			}
			ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
			c := &option.MASQUEClientEndpointOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 18443},
				Username:      s.authUsers[0].Name, Password: s.authUsers[0].Password, Version: v, DisableVersionFallback: true,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "example.org", CertificatePath: cert}},
			}
			opts := option.Options{Endpoints: []option.Endpoint{{Tag: "test-client", Type: "masque-client", Options: c}}}
			if v == 3 {
				raw, e := os.ReadFile(dir + "/sub.json")
				if e != nil {
					t.Fatal(e)
				}
				opts, e = json.UnmarshalExtendedContext[option.Options](ctx, raw)
				if e != nil {
					t.Fatal(e)
				}
				opts.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).TLS.CertificatePath = cert
			}
			client, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			if err = client.Start(); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ep, ok := client.Outbound().Outbound(opts.Endpoints[0].Tag)
			if !ok {
				t.Fatal("endpoint")
			}
			tcp, err := net.Listen("tcp", "192.0.2.9:19090")
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			go func() {
				conn, e := tcp.Accept()
				if e == nil {
					defer conn.Close()
					io.Copy(conn, conn)
				}
			}()
			udp, err := net.ListenPacket("udp", "192.0.2.9:19090")
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go func() {
				p := make([]byte, 128)
				n, a, e := udp.ReadFrom(p)
				if e == nil {
					udp.WriteTo(p[:n], a)
				}
			}()
			for _, network := range []string{"tcp", "udp"} {
				ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				var conn net.Conn
				var e error
				for ctx.Err() == nil {
					conn, e = ep.DialContext(ctx, network, M.ParseSocksaddr("192.0.2.9:19090"))
					if e == nil {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
				if e != nil {
					t.Fatal(network, e)
				}
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e = conn.Write([]byte("hello")); e != nil {
					t.Fatal(network, e)
				}
				p := make([]byte, 5)
				if _, e = io.ReadFull(conn, p); e != nil || string(p) != "hello" {
					t.Fatal(network, e)
				}
				conn.Close()
			}
			if external {
				return
			}
			rows, _, _ := s.collectUsage()
			if len(rows) != 1 || rows[0].UID != 42 || rows[0].Upload != 10 || rows[0].Download != 10 {
				t.Fatalf("ledger: %+v", rows)
			}
		})
	}
}

func TestNaiveCertificateReload(t *testing.T) {
	dir := os.Getenv("MASQUE_FIXTURES")
	if dir == "" {
		t.Skip("isolated fixtures required")
	}
	s := New(naiveAPI{}, &controller.Config{ListenIP: "127.0.0.1", CertConfig: &mylego.CertConfig{CertMode: "file", CertFile: dir + "/cert.pem", KeyFile: dir + "/key.pem"}})
	s.nodeInfo = &api.NodeInfo{NodeType: "NaiveProxy", Port: 18444, TransportProtocol: "tcp\nudp", SNI: "example.org"}
	s.inboundTag = "naive"
	s.syncUsers(&[]api.UserInfo{{UID: 42, UUID: "demo"}})
	b, _, err := s.buildSingBox()
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	s.box = b
	i, _ := b.Inbound().Get("naive")
	n := i.(*naiveListener)
	old := n.cert.Load()
	s.nodeInfo.SNI = "different.invalid"
	if s.refreshNaiveCertificate() == nil || n.cert.Load() != old {
		t.Fatal("accepted wrong domain")
	}
	s.nodeInfo.SNI = "example.org"
	if err = s.refreshNaiveCertificate(); err != nil || n.cert.Load() == old {
		t.Fatal("valid reload", err)
	}
	s.syncUsers(&[]api.UserInfo{})
	if err = s.refreshNaive(); err != nil || n.handler.Load() != nil {
		t.Fatal("empty user list", err)
	}
}
