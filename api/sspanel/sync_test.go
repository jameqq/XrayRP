package sspanel

import (
	"encoding/json"
	"fmt"
	"github.com/Mtoly/XrayRP/api"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestSyncRetry(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	var ids []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-XrayRP-Sync") != "2" {
			t.Error("sync version")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mod_mu/users":
			w.Header().Set("X-Traffic-Protocol", "2")
			w.Header().Set("ETag", `W/"ok"`)
			if r.Header.Get("If-None-Match") == `W/"ok"` {
				w.WriteHeader(304)
				return
			}
			fmt.Fprint(w, `{"ret":1,"data":[{"id":1,"uuid":"a","node_iplimit":3,"alive_ip":1}]}`)
		case "/mod_mu/users/traffic-v2":
			var b trafficBatch
			if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.ID) != 32 || b.Start > b.End || len(b.Data) != 1 || b.Data[0].Download != 13 {
				t.Error("payload")
				return
			}
			ids = append(ids, b.ID)
			if len(ids) > 1 {
				w.Header().Set("X-Traffic-Ack", b.ID)
			}
			fmt.Fprint(w, `{"ret":1}`)
		default:
			t.Error("unexpected path")
		}
	}))
	defer s.Close()
	cfg := &api.Config{NodeID: 641, APIHost: s.URL}
	c := New(cfg)
	users, err := c.GetUserList()
	if err != nil || len(*users) != 1 || (*users)[0].DeviceLimit != 2 || !c.durable {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := c.GetUserList(); err == nil || err.Error() != api.UserNotModified {
		t.Fatal("304")
	}
	c.InvalidateUsers()
	if _, err := c.GetUserList(); err != nil {
		t.Fatal(err)
	}
	if err := c.ReportUserTraffic(&[]api.UserTraffic{{UID: 1, Download: 13}}); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(c.queueDir())
	if len(files) != 1 {
		t.Fatal("lost unacknowledged report")
	}
	c = New(cfg)
	if _, err := c.GetUserList(); err != nil {
		t.Fatal(err)
	}
	c.FlushPending()
	files, _ = os.ReadDir(c.queueDir())
	if len(files) != 0 || len(ids) != 2 || ids[0] != ids[1] {
		t.Fatal("restart retry or acknowledgement")
	}
}
func TestBadListETag(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `W/"bad"`)
		fmt.Fprint(w, `{"ret":1,"data":{}}`)
	}))
	defer s.Close()
	c := New(&api.Config{APIHost: s.URL})
	if _, err := c.GetUserList(); err == nil || c.validator("users") != "" {
		t.Fatal("bad list accepted")
	}
}
