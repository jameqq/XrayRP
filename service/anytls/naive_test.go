package anytls

import (
	"github.com/Mtoly/XrayRP/api"
	"testing"
)

type naiveAPI struct{ api.API }

func (naiveAPI) Describe() api.ClientInfo { return api.ClientInfo{NodeType: "NaiveProxy"} }

func TestNaiveRotation(t *testing.T) {
	s := New(naiveAPI{}, nil)
	users := []api.UserInfo{{UID: 42, UUID: "old", Passwd: "not-used", DeviceLimit: 1, SpeedLimit: 4096}, {UID: 43}}
	s.syncUsers(&users)
	if len(s.authUsers) != 1 || s.authUsers[0] != naiveUser("old") {
		t.Fatal("unexpected credentials")
	}
	k := s.authUsers[0].Name
	if s.rateLimiters[k].Limit() != 4096 || !s.allowConnection(k, "192.0.2.1") {
		t.Fatal("limits")
	}
	s.collectUsage()
	if s.allowConnection(k, "192.0.2.2") {
		t.Fatal("lost device limit on upload")
	}
	s.addTraffic(k, 15, 16)
	users[0].UUID = "new"
	s.syncUsers(&users)
	if s.allowConnection(k, "192.0.2.1") || s.authUsers[0] != naiveUser("new") {
		t.Fatal("rotation")
	}
	rows, _, snapshot := s.collectUsage()
	if len(rows) != 1 || rows[0].UID != 42 || rows[0].Upload != 15 || rows[0].Download != 16 {
		t.Fatal("lost bytes during rotation")
	}
	s.restoreTraffic(snapshot)
	rows, _, _ = s.collectUsage()
	if len(rows) != 1 || rows[0].UID != 42 || rows[0].Download != 16 {
		t.Fatal("retry")
	}
	rows, _, _ = s.collectUsage()
	if len(rows) != 0 || len(s.traffic) != 1 {
		t.Fatal("duplicate or stale counters")
	}
}

func TestNaiveSharedAccounting(t *testing.T) {
	s := New(naiveAPI{}, nil)
	s.syncUsers(&[]api.UserInfo{{UID: 42, UUID: "a", DeviceLimit: 1}})
	k := s.authUsers[0].Name
	for _, v := range []int{2, 3} {
		if !s.allowConnection(k, "192.0.2.1") {
			t.Fatal("one device on two transports")
		}
		c := connCounter{svc: s, user: k, protocol: v}
		c.count(int64(v), 10)
	}
	if s.allowConnection(k, "192.0.2.2") {
		t.Fatal("device limit")
	}
	rows, _, snap := s.collectUsage()
	if len(rows) != 1 || rows[0].Upload != 5 || rows[0].Download != 20 {
		t.Fatal("double billing")
	}
	s.restoreTraffic(snap)
	s.collectUsage()
	if s.naiveH2.Load() != 12 || s.naiveH3.Load() != 13 {
		t.Fatal("telemetry changed on retry")
	}
}
