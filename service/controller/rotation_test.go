package controller

import (
	"github.com/Mtoly/XrayRP/api"
	"testing"
)

func TestCredentialRotation(t *testing.T) {
	before := []api.UserInfo{{UID: 1, UUID: "old", Passwd: "p"}, {UID: 2, UUID: "untouched"}}
	after := append([]api.UserInfo(nil), before...)
	after[0].UUID = "new"
	removed, added := compareUserList(&before, &after)
	if len(removed) != 1 || len(added) != 1 || removed[0] != before[0] || added[0] != after[0] {
		t.Fatalf("UUID rotation must remove and re-add only UID 1, removed=%d added=%d", len(removed), len(added))
	}
	removed, added = compareUserList(&after, &after)
	if len(removed)+len(added) != 0 {
		t.Fatal("unchanged credentials")
	}
	after[0] = before[0]
	after[0].Passwd = "newpassword"
	removed, added = compareUserList(&before, &after)
	if len(removed) != 1 || len(added) != 1 {
		t.Fatal("password rotation")
	}
}
