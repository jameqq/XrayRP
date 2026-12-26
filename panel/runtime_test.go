package panel

import "testing"

func TestBuildPanelRuntime(t *testing.T) {
	p := New(&Config{})
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Server.Dispatcher == nil || p.Server.Inbound == nil || p.Server.Outbound == nil {
		t.Fatal("core handlers not initialized")
	}
	stats := p.Server.Policy.ForLevel(0).Stats
	if !stats.UserUplink || !stats.UserDownlink {
		t.Fatal("per-user traffic accounting disabled")
	}
}
