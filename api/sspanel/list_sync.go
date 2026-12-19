package sspanel

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/go-resty/resty/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type listState struct {
	sync.Mutex
	rows     []UserResponse
	revision string
	applied  string
	lastFull time.Time
}

type listPatch struct {
	Base    string         `json:"base"`
	Changed []UserResponse `json:"changed"`
	Removed []int          `json:"removed"`
}

func mergeList(previous []UserResponse, base string, raw json.RawMessage) ([]UserResponse, error) {
	var d listPatch
	if json.Unmarshal(raw, &d) != nil || d.Base == "" || d.Base != base || d.Changed == nil || d.Removed == nil {
		return nil, errors.New("invalid change set")
	}
	users := make(map[int]UserResponse, len(previous))
	for _, v := range previous {
		users[v.ID] = v
	}
	for _, id := range d.Removed {
		delete(users, id)
	}
	for _, v := range d.Changed {
		if v.ID < 1 {
			return nil, errors.New("invalid user id")
		}
		users[v.ID] = v
	}
	rows := make([]UserResponse, 0, len(users))
	for _, v := range users {
		rows = append(rows, v)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

// The controller calls this only after the live inbound accepted the new users.
func (c *APIClient) UsersApplied() {
	c.list.Lock()
	defer c.list.Unlock()
	c.list.applied = c.list.revision
}

func (c *APIClient) listRequest() *resty.Request {
	r := c.client.R().SetHeader("X-List-Sync", "1").SetHeader("X-Backend-Version", "9.12.19")
	if c.list.applied != "" {
		r.SetHeader("X-List-Applied", c.list.applied)
	}
	if !c.list.lastFull.IsZero() && time.Since(c.list.lastFull) < 15*time.Minute {
		r.SetHeader("If-None-Match", c.validator("users"))
		if c.list.revision != "" && c.validator("users") != "" {
			r.SetHeader("X-List-Base", c.list.revision)
		}
	}
	pending, oldest, isolated := queueStats(c.queueDir())
	r.SetHeader("X-Traffic-Queue", fmt.Sprintf("%d,%d,%d,%d", pending, oldest, isolated, c.failed.Load()))
	return r
}

func queueStats(dir string) (count int, oldest int64, isolated int) {
	files, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			isolated++
		}
		return
	}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		if strings.HasSuffix(f.Name(), ".bad") {
			isolated++
			continue
		}
		if filepath.Ext(f.Name()) != ".json" {
			continue
		}
		count++
		if oldest == 0 {
			if info, err := f.Info(); err == nil {
				oldest = info.ModTime().Unix()
			}
		}
	}
	return
}
