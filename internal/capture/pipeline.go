package capture

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/netparse"
)

// Pipeline wires a packet source through the flow tracker into an inventory.
type Pipeline struct {
	Inventory *inventory.Inventory
	resolver  inventory.Resolver
	tracker   *flow.Tracker
	pcapOut   *netparse.PcapWriter

	mu     sync.Mutex
	stats  flow.Stats
	active int
}

// NewPipeline creates a pipeline. pcapOut, if non-nil, receives a copy of
// every TCP packet that belongs to a tracked TLS handshake candidate.
func NewPipeline(inv *inventory.Inventory, r inventory.Resolver, cfg flow.Config) *Pipeline {
	p := &Pipeline{Inventory: inv, resolver: r}
	p.tracker = flow.New(cfg, func(h flow.Handshake) {
		inv.Add(inventory.Classify(h, p.resolver))
	})
	return p
}

// WritePcap mirrors decoded TCP packets to w.
func (p *Pipeline) WritePcap(w *netparse.PcapWriter) { p.pcapOut = w }

// Feed processes one IP packet.
func (p *Pipeline) Feed(ts time.Time, pkt []byte) {
	seg, err := netparse.DecodeIP(pkt)
	if err != nil {
		return
	}
	if p.pcapOut != nil {
		p.pcapOut.Write(ts, pkt)
	}
	p.tracker.Process(ts, seg)
}

// Stats returns tracker counters (safe to call concurrently with Run).
func (p *Pipeline) Stats() (flow.Stats, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats, p.active
}

func (p *Pipeline) publish() {
	p.mu.Lock()
	p.stats, p.active = p.tracker.Stats, p.tracker.Active()
	p.mu.Unlock()
}

// Run reads src until EOF or ctx is cancelled. For live sources, idle flows
// are swept every second.
func (p *Pipeline) Run(ctx context.Context, src Source) error {
	lastSweep := time.Now()
	for {
		if ctx.Err() != nil {
			p.tracker.Flush()
			p.publish()
			return nil
		}
		pkt, ts, err := src.Next()
		if err == io.EOF {
			p.tracker.Flush()
			p.publish()
			return nil
		}
		if err != nil {
			p.tracker.Flush()
			p.publish()
			return err
		}
		if pkt != nil {
			p.Feed(ts, pkt)
		}
		if ts.Sub(lastSweep) >= time.Second {
			p.tracker.Sweep(ts)
			p.publish()
			lastSweep = ts
		}
	}
}

// Flush finalizes in-flight flows.
func (p *Pipeline) Flush() {
	p.tracker.Flush()
	p.publish()
}
