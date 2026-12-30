package webhook

import (
	"context"
	"log"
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

	failures int // consecutive; only touched by the goroutine that refreshes
}

// logEvery limits the repetition of a persisting error.
const logEvery = 30

func (p *Poller) refresh() {
	v, err := p.fetch()
	if err != nil {
		if p.failures%logEvery == 0 {
			log.Printf("cannot read the freeze flag, keeping active=%t: %v", p.Active(), err)
		}
		p.failures++
		return
	}
	if p.failures > 0 {
		log.Printf("the freeze flag is readable again after %d failed attempts", p.failures)
		p.failures = 0
	}
	p.mu.Lock()
	p.active, p.lastOK = v, time.Now()
	p.mu.Unlock()
}

// Ready reports whether the flag has been read at least once. Until then the
// webhook does not know whether a freeze is on and must not take traffic.
func (p *Poller) Ready() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return !p.lastOK.IsZero()
}

// NewPoller does an initial synchronous fetch so the first admission call already
// has a value, then returns the poller ready to Start.
func NewPoller(interval time.Duration, fetch func() (bool, error)) *Poller {
	p := &Poller{fetch: fetch, interval: interval}
	p.refresh()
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
			p.refresh()
		}
	}
}
