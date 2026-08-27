package webhook

import (
	"context"
	"sync"
	"time"
)

// Poller is a StateProvider that periodically refreshes the freeze flag via a
// caller-supplied fetch function (which reads the param ConfigMap). Keeping fetch
// as a closure avoids coupling this package to the cluster package.
type Poller struct {
	fetch    func() (bool, error)
	interval time.Duration

	mu     sync.RWMutex
	active bool
	lastOK time.Time
}

// NewPoller does an initial synchronous fetch so the first admission call already
// has a value, then returns the poller ready to Start.
func NewPoller(interval time.Duration, fetch func() (bool, error)) *Poller {
	p := &Poller{fetch: fetch, interval: interval}
	if v, err := fetch(); err == nil {
		p.active = v
		p.lastOK = time.Now()
	}
	return p
}

// Active returns the last known freeze state. On fetch failure the last good
// value is retained (fail static), which is the safe behaviour: a blip in
// reading the flag should not flip the freeze.
func (p *Poller) Active() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.active
}

// Start runs the refresh loop until ctx is cancelled.
func (p *Poller) Start(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if v, err := p.fetch(); err == nil {
				p.mu.Lock()
				p.active, p.lastOK = v, time.Now()
				p.mu.Unlock()
			}
		}
	}
}
