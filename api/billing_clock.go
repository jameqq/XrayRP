package api

import (
	"sync"
	"time"
)

type TrafficJournal interface {
	Durable() bool
	Checkpoint([]UserTraffic, int64) error
}

func ConfirmUsers(a API) {
	if c, ok := a.(interface{ UsersApplied() }); ok {
		c.UsersApplied()
	}
}

// A panel with a known billing boundary may request an extra pre-midnight sample.
// Ordinary polling continues even when a panel does not advertise this feature.
type BillingClock struct {
	stop chan struct{}
	wg   sync.WaitGroup
}

func (b *BillingClock) Start(a API, interval int, sample func() error) {
	client, ok := a.(interface{ NextBoundary() int64 })
	if !ok || interval < 2 {
		return
	}
	b.stop = make(chan struct{})
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		var last int64
		for {
			at := client.NextBoundary()
			delay := time.Until(time.Unix(at-1, 0))
			sampleDue := at > last && delay > 0 && delay < 24*time.Hour
			if !sampleDue {
				delay = time.Duration(interval) * time.Second
			}
			timer := time.NewTimer(delay)
			select {
			case <-b.stop:
				timer.Stop()
				return
			case <-timer.C:
				if sampleDue && at == client.NextBoundary() && time.Now().Unix() < at {
					last = at
					_ = sample()
				}
			}
		}
	}()
}

func (b *BillingClock) Stop() {
	if b.stop != nil {
		close(b.stop)
		b.wg.Wait()
		b.stop = nil
	}
}

// Spread the initial task phase without changing the accounting interval.
func Stagger(nodeID, seconds int, fn func() error) func() error {
	var once sync.Once
	return func() error {
		once.Do(func() {
			if seconds >= 10 {
				time.Sleep(time.Duration((uint64(nodeID)*997)%uint64(min(seconds*200, 3000))) * time.Millisecond)
			}
		})
		return fn()
	}
}
