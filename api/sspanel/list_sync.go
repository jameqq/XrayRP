package sspanel

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Mtoly/XrayRP/common/versioninfo"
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
	touched := make(map[int]bool, len(d.Removed)+len(d.Changed))
	for _, id := range d.Removed {
		if id < 1 || touched[id] {
			return nil, errors.New("invalid removal")
		}
		touched[id] = true
		delete(users, id)
	}
	for _, v := range d.Changed {
		if v.ID < 1 || touched[v.ID] {
			return nil, errors.New("invalid or conflicting user id")
		}
		touched[v.ID] = true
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
	r := c.client.R().SetHeader("X-List-Sync", "1").SetHeader("X-Backend-Version", versioninfo.Version)
	if c.list.applied != "" {
		r.SetHeader("X-List-Applied", c.list.applied)
	}
	if tag := c.validator("users"); tag != "" && !c.list.lastFull.IsZero() && time.Since(c.list.lastFull) < 15*time.Minute {
		r.SetHeader("If-None-Match", tag)
		if c.list.revision != "" {
			r.SetHeader("X-List-Base", c.list.revision)
		}
	}
	pending, oldest, isolated, amount := inspectQueue(c.queueDir())
	r.SetHeader("X-Queue-Bytes", fmt.Sprint(amount)).SetHeader("X-Node-Time", fmt.Sprint(time.Now().Unix())).SetHeader("X-Panel-Ms", fmt.Sprint(c.lastLatency.Load()))
	r.SetHeader("X-Traffic-Queue", fmt.Sprintf("%d,%d,%d,%d", pending, oldest, isolated, c.failed.Load()))
	return r
}

func queueStats(dir string) (int, int64, int) {
	n, t, b, _ := inspectQueue(dir)
	return n, t, b
}

// Bound the work of inspecting large queues. -1 denotes an unknown byte total.
func inspectQueue(dir string) (count int, oldest int64, isolated int, amount int64) {
	files, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			isolated++
		}
		return
	}
	for _, f := range files {
		if f.Type()&os.ModeSymlink != 0 {
			isolated++
			continue
		}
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
		if amount >= 0 {
			info, e := f.Info()
			if count > 128 || e != nil || info.Size() > 2<<20 {
				amount = -1
			} else {
				raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
				var b trafficBatch
				if err != nil || json.Unmarshal(raw, &b) != nil {
					amount = -1
				} else {
					for _, row := range b.Data {
						amount += row.Upload + row.Download
					}
				}
			}
		}
		if oldest == 0 {
			if info, err := f.Info(); err == nil {
				oldest = info.ModTime().Unix()
			}
		}
	}
	return
}
