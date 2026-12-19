package sspanel

import (
	"encoding/json"
	"github.com/Mtoly/XrayRP/api"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheckpointRestart(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	var got trafficBatch
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.Header().Set("X-Traffic-Ack", got.ID)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{\"ret\":1}"))
	}))
	defer s.Close()
	cfg := &api.Config{APIHost: s.URL, NodeID: 12}
	c := New(cfg)
	at := time.Now().Unix() - 2
	rows := []api.UserTraffic{{UID: 2, Download: 148, Upload: 52}}
	if c.Checkpoint(rows, at) == nil {
		t.Fatal("queue must be negotiated")
	}
	c.durable = true
	if err := c.Checkpoint(rows, at); err != nil {
		t.Fatal(err)
	}
	if n, _, bad, b := inspectQueue(c.queueDir()); n != 1 || bad != 0 || b != 200 {
		t.Fatal(n, bad, b)
	}
	d := New(cfg)
	d.durable = true
	d.FlushPending()
	if n, _, _, _ := inspectQueue(d.queueDir()); n != 0 || got.End != at || len(got.Data) != 1 || got.Data[0].Download != 148 {
		t.Fatal("replay")
	}
}
