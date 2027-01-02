package sspanel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/Mtoly/XrayRP/api"
	log "github.com/sirupsen/logrus"
	"os"
	"path/filepath"
	"time"
)

type trafficBatch struct {
	ID    string        `json:"report_id"`
	Start int64         `json:"period_start"`
	End   int64         `json:"period_end"`
	Data  []UserTraffic `json:"data"`
}

func (c *APIClient) queueDir() string {
	root := os.Getenv("XRAYR_TRAFFIC_DIR")
	if root == "" {
		root = "/etc/XrayR/.traffic"
	}
	return filepath.Join(root, fmt.Sprintf("%x-%d", sha256.Sum256([]byte(c.APIHost)), c.NodeID))
}

// Only return an error to the counter owner before durable handoff. Once
// committed to disk, the exact same report ID is used until acknowledged.
func (c *APIClient) enqueue(data []UserTraffic, now int64) error {
	if err := c.persist(data, now); err != nil {
		return err
	}
	if err := c.flush(c.queueDir()); err != nil {
		c.failed.Add(1)
		log.Warnf("Node %d traffic retained locally: %v", c.NodeID, err)
	} else {
		c.failed.Store(0)
	}
	return nil
}

// Checkpoints do no network I/O. Only durable queues may accept ownership.
func (c *APIClient) Checkpoint(rows []api.UserTraffic, at int64) error {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if !c.durable {
		return fmt.Errorf("no durable traffic protocol")
	}
	data := make([]UserTraffic, 0, len(rows))
	for _, x := range rows {
		data = append(data, UserTraffic{UID: x.UID, Upload: x.Upload, Download: x.Download})
	}
	return c.persist(data, at)
}
func (c *APIClient) Durable() bool {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	return c.durable
}

func (c *APIClient) persist(data []UserTraffic, now int64) error {
	dir := c.queueDir()
	if len(data) != 0 {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		start := c.lastBatch
		if start == 0 || start > now {
			start = now
		}
		b := trafficBatch{fmt.Sprintf("%x", nonce), start, now, data}
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		file := filepath.Join(dir, fmt.Sprintf("%012d-%s.json", now, b.ID))
		f, err := os.OpenFile(file+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = f.Write(raw); err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err == nil {
			err = os.Rename(file+".tmp", file)
		}
		if err != nil {
			os.Remove(file + ".tmp")
			return err
		}
		if d, e := os.Open(dir); e == nil {
			d.Sync()
			d.Close()
		}
	}
	c.lastBatch = now
	return nil
}

func (b *trafficBatch) valid() bool {
	if len(b.ID) != 32 || len(b.Data) == 0 || b.Start <= 0 || b.Start > b.End {
		return false
	}
	for _, ch := range b.ID {
		if !(ch >= 'a' && ch <= 'f' || ch >= '0' && ch <= '9') {
			return false
		}
	}
	for _, row := range b.Data {
		if row.UID <= 0 || row.Upload < 0 || row.Download < 0 {
			return false
		}
	}
	return true
}

func (c *APIClient) flush(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	processed := 0
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		if processed >= 32 || time.Now().After(deadline) {
			break
		}
		processed++
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var batch trafficBatch
		if err = json.Unmarshal(raw, &batch); err != nil || !batch.valid() || e.Name() != fmt.Sprintf("%012d-%s.json", batch.End, batch.ID) {
			if err = os.Rename(path, path+".bad"); err != nil {
				return err
			}
			log.Warnf("Node %d: isolated invalid traffic batch", c.NodeID)
			continue
		}
		res, err := c.client.R().SetQueryParam("node_id", fmt.Sprint(c.NodeID)).
			SetHeader("Content-Type", "application/json").SetBody(raw).SetResult(&Response{}).ForceContentType("application/json").Post("/mod_mu/users/traffic-v2")
		if err == nil && res != nil && (res.StatusCode() == 409 || res.StatusCode() == 422 && res.Header().Get("X-Clock-Skew") != "1") {
			if err = os.Rename(path, path+".bad"); err != nil {
				return err
			}
			log.Warnf("Node %d: rejected batch isolated (HTTP %d)", c.NodeID, res.StatusCode())
			continue
		}
		if err == nil && res != nil && res.StatusCode() == 422 && res.Header().Get("X-Clock-Skew") == "1" {
			return fmt.Errorf("panel rejected sample time, check system clock")
		}
		if err != nil || res == nil || res.StatusCode() != 200 {
			return fmt.Errorf("panel unavailable")
		}
		ack, ok := res.Result().(*Response)
		if !ok || ack == nil || ack.Ret != 1 || res.Header().Get("X-Traffic-Ack") != batch.ID {
			return fmt.Errorf("batch not acknowledged")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// Called on idle intervals as well, so a quiet node can finish retries.
func (c *APIClient) FlushPending() {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.durable {
		_ = c.enqueue(nil, time.Now().Unix())
	}
}
