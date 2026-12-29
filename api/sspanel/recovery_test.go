package sspanel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mtoly/XrayRP/api"
)

func TestListRecovery(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Backend-Version") == "" {
			t.Error("missing version")
		}
		switch n {
		case 1:
			w.Header().Set("ETag", "old")
			w.Header().Set("X-List-Revision", "old")
			fmt.Fprint(w, `{"ret":1,"data":[{"id":1,"uuid":"old"}]}`)
		case 2:
			if r.Header.Get("X-List-Base") != "old" {
				t.Error("missing base")
			}
			w.Header().Set("X-List-Delta", "1")
			w.Header().Set("X-List-Revision", "bad")
			fmt.Fprint(w, `{"ret":1,"data":{"base":"wrong","removed":[],"changed":[]}}`)
		case 3:
			if r.Header.Get("X-List-Base") != "" || r.Header.Get("If-None-Match") != "" {
				t.Error("retry must be unconditional")
			}
			w.Header().Set("X-List-Revision", "new")
			fmt.Fprint(w, `{"ret":1,"data":[{"id":1,"uuid":"new"}]}`)
		default:
			fmt.Fprint(w, `{"ret":1,"data":null}`)
		}
	}))
	defer s.Close()
	c := New(&api.Config{APIHost: s.URL})
	if _, err := c.GetUserList(); err != nil {
		t.Fatal(err)
	}
	c.UsersApplied()
	got, err := c.GetUserList()
	if err != nil || len(*got) != 1 || (*got)[0].UUID != "new" || c.list.applied != "old" {
		t.Fatal("full recovery", err)
	}
	c.UsersApplied()
	if _, err = c.GetUserList(); err == nil || c.list.applied != "new" || c.list.rows[0].UUID != "new" {
		t.Error("null must not revoke the last valid list")
	}
}

func TestListConflictingIDs(t *testing.T) {
	for _, raw := range []string{
		`{"base":"a","removed":[1],"changed":[{"id":1}]}`,
		`{"base":"a","removed":[],"changed":[{"id":2},{"id":2}]}`,
		`{"base":"a","removed":[0],"changed":[]}`,
	} {
		if _, err := mergeList([]UserResponse{{ID: 1}}, "a", json.RawMessage(raw)); err == nil {
			t.Fatal("invalid delta accepted")
		}
	}
}
func TestListRetryBound(t *testing.T) {
	t.Setenv("XRAYR_TRAFFIC_DIR", t.TempDir())
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("X-List-Delta", "1")
		fmt.Fprint(w, `{"ret":1,"data":{"base":"wrong","changed":[],"removed":[]}}`)
	}))
	defer s.Close()
	c := New(&api.Config{APIHost: s.URL})
	if _, err := c.GetUserList(); err == nil || n != 2 || c.validator("users") != "" {
		t.Fatal("unbounded retry or stale list")
	}
}
