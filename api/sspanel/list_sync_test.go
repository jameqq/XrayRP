package sspanel

import (
	"encoding/json"
	"fmt"
	"github.com/Mtoly/XrayRP/api"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListDelta(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	step := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step++
		w.Header().Set("ETag", fmt.Sprintf("\"%d\"", step))
		w.Header().Set("X-List-Revision", fmt.Sprint(step))
		w.Header().Set("X-Billing-Boundary", "1990000000")
		if step == 2 || step == 3 {
			if r.Header.Get("X-List-Applied") != "1" {
				t.Error("incorrect application confirmation")
			}
			w.Header().Set("X-List-Delta", "1")
			fmt.Fprint(w, `{"ret":1,"data":{"base":"1","changed":[{"id":2,"uuid":"new"}],"removed":[1]}}`)
			return
		}
		if r.Header.Get("X-List-Base") != "" {
			t.Error("full refresh expected")
		}
		fmt.Fprint(w, `{"ret":1,"data":[{"id":1},{"id":2,"uuid":"old"}]}`)
	}))
	defer s.Close()
	c := New(&api.Config{APIHost: s.URL, NodeID: 2})
	u, err := c.GetUserList()
	if err != nil || len(*u) != 2 || c.NextBoundary() != 1990000000 {
		t.Fatal(err)
	}
	api.ConfirmUsers(c)
	u, err = c.GetUserList()
	if err != nil || len(*u) != 1 || (*u)[0].UUID != "new" {
		t.Fatal("incorrect delta")
	}
	u, err = c.GetUserList()
	if err != nil || step != 4 || len(*u) != 2 || (*u)[1].UUID != "old" || c.list.revision != "4" {
		t.Fatal("wrong base must trigger an immediate full refresh")
	}
}
func TestQueueIsolation(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"broken.json", "second.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := &APIClient{}
	if err := c.flush(dir); err != nil {
		t.Fatal(err)
	}
	n, _, bad := queueStats(dir)
	if n != 0 || bad != 2 {
		t.Fatal("damaged queue entries not isolated")
	}
}

func TestClockRetry(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	var count int
	var id string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b trafficBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
			return
		}
		count++
		if count == 1 {
			id = b.ID
			w.Header().Set("X-Clock-Skew", "1")
			w.WriteHeader(422)
			return
		}
		if b.ID != id {
			t.Error("batch changed")
		}
		w.Header().Set("X-Traffic-Ack", id)
		fmt.Fprint(w, "{\"ret\":1}")
	}))
	defer s.Close()
	c := New(&api.Config{NodeID: 2, APIHost: s.URL})
	c.durable = true
	if err := c.enqueue([]UserTraffic{{UID: 42, Download: 15}}, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if n, _, bad := queueStats(c.queueDir()); n != 1 || bad != 0 {
		t.Fatal("skew discarded the batch")
	}
	c.FlushPending()
	if n, _, bad := queueStats(c.queueDir()); n != 0 || bad != 0 || count != 2 {
		t.Fatal("clock retry failed")
	}
}

func TestQueueIsolationBudget(t *testing.T) {
	dir := t.TempDir()
	c := &APIClient{}
	for j := 0; j < 35; j++ {
		b := trafficBatch{ID: fmt.Sprintf("%032x", j), Start: 1, End: 2, Data: []UserTraffic{{UID: 1, Download: -1}}}
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "000000000002-"+b.ID+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{32, 35} {
		if err := c.flush(dir); err != nil {
			t.Fatal(err)
		}
		if n, _, bad := queueStats(dir); bad != want || n != 35-want {
			t.Fatalf("pending %d isolated %d", n, bad)
		}
	}
}
