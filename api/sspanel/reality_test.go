package sspanel

import (
	"encoding/json"
	"github.com/Mtoly/XrayRP/api"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRealityHeartbeat(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	for _, want := range []any{true, false, nil} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body["backend_version"] == nil {
				t.Error("missing backend version")
			}
			profile, reported := body["vless_profile"].(map[string]any)
			if reported != (want != nil) || (reported && (len(profile) != 3 || profile["vision"] != true || profile["encrypted"] != true || profile["transport"] != "xhttp")) {
				t.Error("unexpected profile")
			}
			value, ok := body["reality_requires_x25519mlkem768"]
			if value != want || ok != (want != nil) || r.URL.Path != "/mod_mu/nodes/7/info" || body["uptime"] != "25" {
				t.Errorf("wrong heartbeat: %v", body)
			}
			w.Write([]byte(`{"ret":1,"data":"ok"}`))
		}))
		client := New(&api.Config{APIHost: s.URL, NodeID: 7})
		status := &api.NodeStatus{Uptime: 25}
		if b, ok := want.(bool); ok {
			status.RealityRequiresMLKEM = &b
			status.Vless = &api.VlessProfile{Vision: true, Encrypted: true, Transport: "xhttp"}
		}
		if err := client.ReportNodeStatus(status); err != nil {
			t.Error(err)
		}
		s.Close()
	}
}
