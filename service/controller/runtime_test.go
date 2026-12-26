package controller

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"

	"github.com/Mtoly/XrayRP/api"
)

type runtimePanel struct{ api.API }

func (runtimePanel) Describe() api.ClientInfo { return api.ClientInfo{} }

func TestBuildManagedHandlers(t *testing.T) {
	cfg, err := (&conf.Config{Stats: &conf.StatsConfig{}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c := New(server, runtimePanel{}, &Config{ListenIP: "127.0.0.1", SendIP: "0.0.0.0"}, "SSPanel")
	c.Tag = "VLESS_127.0.0.1_12345_1"
	c.nodeInfo = &api.NodeInfo{NodeType: "VLESS", Port: 12345, TransportProtocol: "tcp"}
	in, err := InboundBuilder(c.config, c.nodeInfo, c.Tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.addInbound(in); err != nil {
		t.Fatal(err)
	}
	out, err := OutboundBuilder(c.config, c.nodeInfo, c.Tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.addOutbound(out); err != nil {
		t.Fatal(err)
	}
	w, ok := server.Outbound.GetHandler(c.Tag).(*dataPathWrapper)
	if !ok || w.limiter == nil || w.ruleMgr == nil {
		t.Fatal("managed outbound missing limiter or rule manager")
	}
	h, err := server.Inbound.GetHandler(context.Background(), c.Tag)
	if err != nil {
		t.Fatal(err)
	}
	manager := h.Proxy.(proxy.UserManager)
	users := []api.UserInfo{{UID: 1, Email: "test@example.invalid"}}
	for _, id := range []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"} {
		users[0].UUID = id
		batch := c.buildVlessUser(&users)
		if err := c.addUsers(batch, c.Tag); err != nil {
			t.Fatal(err)
		}
		email := batch[0].Email
		want, err := batch[0].ToMemoryUser()
		if err != nil {
			t.Fatal(err)
		}
		if got := manager.GetUser(context.Background(), email); got == nil || !got.Account.Equals(want.Account) {
			t.Fatal("stale user after rotation")
		}
		if server.Stats.GetCounter("user>>>"+email+">>>traffic>>>uplink") == nil {
			t.Fatal("missing user traffic counter")
		}
		if err := c.removeUsers([]string{email}, c.Tag); err != nil {
			t.Fatal(err)
		}
		if manager.GetUser(context.Background(), email) != nil {
			t.Fatal("user still present after removal")
		}
	}
}
