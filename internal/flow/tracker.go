// Package flow reassembles the first bytes of each direction of TCP
// connections that start with a TLS ClientHello and emits one Handshake per
// observed TLS session.
package flow

import (
	"net/netip"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/netparse"
	"github.com/sudharsanomprakash/kexray/internal/tlsparse"
)

// Handshake is one observed TLS handshake.
type Handshake struct {
	Time   time.Time
	Client netip.AddrPort
	Server netip.AddrPort
	Hello  *tlsparse.ClientHello
	// ServerFlight is nil when the server's response was not observed
	// (asymmetric routing, capture started mid-flow, connection refused).
	ServerFlight *tlsparse.ServerFlight
}

// Stats are tracker counters, exported as metrics.
type Stats struct {
	Segments       uint64
	FlowsStarted   uint64
	FlowsDropped   uint64 // table full
	NotTLS         uint64
	Handshakes     uint64
	Duplicates     uint64 // same handshake seen on several interfaces/NAT legs
	PartialEmitted uint64
}

// Config tunes the tracker.
type Config struct {
	MaxFlows    int           // concurrent half-open handshakes tracked
	IdleTimeout time.Duration // finalize flows with no progress after this
	MaxBytes    int           // per-direction reassembly cap
}

// Tracker is not safe for concurrent use; feed it from one goroutine.
type Tracker struct {
	cfg   Config
	emit  func(Handshake)
	flows map[key]*flowState
	dedup *recentSet
	Stats Stats
}

type key struct{ client, server netip.AddrPort }

type flowState struct {
	created, lastSeen time.Time
	client, server    half
	hello             *tlsparse.ClientHello
	serverFlight      *tlsparse.ServerFlight
	clientDone        bool
	serverDone        bool
}

type half struct {
	isn     uint32
	haveISN bool
	segs    []segment
	contig  []byte
}

type segment struct {
	off  int
	data []byte
}

// New creates a tracker that calls emit for each handshake.
func New(cfg Config, emit func(Handshake)) *Tracker {
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = 65536
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 15 * time.Second
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 10
	}
	return &Tracker{cfg: cfg, emit: emit, flows: make(map[key]*flowState), dedup: newRecentSet(1 << 16)}
}

// Active returns the number of in-progress flows.
func (t *Tracker) Active() int { return len(t.flows) }

// Process feeds one decoded TCP segment.
func (t *Tracker) Process(ts time.Time, seg netparse.TCPSegment) {
	t.Stats.Segments++
	if f, ok := t.flows[key{seg.Src, seg.Dst}]; ok {
		t.onSegment(ts, key{seg.Src, seg.Dst}, f, true, seg)
		return
	}
	if f, ok := t.flows[key{seg.Dst, seg.Src}]; ok {
		t.onSegment(ts, key{seg.Dst, seg.Src}, f, false, seg)
		return
	}
	if !looksLikeClientHello(seg.Payload) {
		return
	}
	if len(t.flows) >= t.cfg.MaxFlows {
		t.Stats.FlowsDropped++
		return
	}
	f := &flowState{created: ts}
	k := key{seg.Src, seg.Dst}
	t.flows[k] = f
	t.Stats.FlowsStarted++
	t.onSegment(ts, k, f, true, seg)
}

// Sweep finalizes flows idle for longer than the idle timeout.
func (t *Tracker) Sweep(now time.Time) {
	for k, f := range t.flows {
		if now.Sub(f.lastSeen) > t.cfg.IdleTimeout {
			t.finish(k, f)
		}
	}
}

// Flush finalizes all flows (end of a pcap file, shutdown).
func (t *Tracker) Flush() {
	for k, f := range t.flows {
		t.finish(k, f)
	}
}

func (t *Tracker) onSegment(ts time.Time, k key, f *flowState, fromClient bool, seg netparse.TCPSegment) {
	f.lastSeen = ts
	h := &f.server
	if fromClient {
		h = &f.client
	}
	if len(seg.Payload) > 0 && h.add(seg.Seq, seg.Payload, t.cfg.MaxBytes) {
		var err error
		if fromClient && !f.clientDone {
			var done bool
			f.hello, done, err = tlsparse.ParseClient(h.contig)
			f.clientDone = done
		} else if !fromClient && !f.serverDone {
			var done bool
			f.serverFlight, done, err = tlsparse.ParseServer(h.contig)
			f.serverDone = done
		}
		if err != nil {
			if f.hello == nil {
				t.Stats.NotTLS++
				delete(t.flows, k)
				return
			}
			// Client side parsed; server spoke something odd. Keep the
			// client facts and stop.
			f.serverDone = true
		}
	}
	if f.clientDone && f.serverDone {
		t.finish(k, f)
		return
	}
	if seg.RST || seg.FIN {
		t.finish(k, f)
	}
}

func (t *Tracker) finish(k key, f *flowState) {
	delete(t.flows, k)
	if f.hello == nil {
		return
	}
	if t.dedup.seen(string(f.hello.Random)) {
		t.Stats.Duplicates++
		return
	}
	t.Stats.Handshakes++
	if !f.serverDone {
		t.Stats.PartialEmitted++
	}
	t.emit(Handshake{Time: f.created, Client: k.client, Server: k.server, Hello: f.hello, ServerFlight: f.serverFlight})
}

// add stores a segment and reports whether the contiguous prefix grew.
func (h *half) add(seq uint32, data []byte, max int) bool {
	if !h.haveISN {
		h.isn, h.haveISN = seq, true
	}
	off := int(int32(seq - h.isn))
	if off < 0 || off >= max {
		return false
	}
	if off+len(data) > max {
		data = data[:max-off]
	}
	if off+len(data) <= len(h.contig) {
		return false // retransmission or duplicate capture
	}
	h.segs = append(h.segs, segment{off: off, data: append([]byte(nil), data...)})
	grew := false
	for progress := true; progress; {
		progress = false
		kept := h.segs[:0]
		for _, s := range h.segs {
			end := s.off + len(s.data)
			switch {
			case end <= len(h.contig):
				// fully consumed
			case s.off <= len(h.contig):
				h.contig = append(h.contig, s.data[len(h.contig)-s.off:]...)
				progress, grew = true, true
			default:
				kept = append(kept, s)
			}
		}
		h.segs = kept
	}
	return grew
}

func looksLikeClientHello(p []byte) bool {
	return len(p) >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[2] <= 0x04 && p[5] == 0x01
}

// recentSet remembers recently seen keys with bounded memory (two
// generations, swapped when the current one fills).
type recentSet struct {
	cur, prev map[string]struct{}
	max       int
}

func newRecentSet(max int) *recentSet {
	return &recentSet{cur: map[string]struct{}{}, prev: map[string]struct{}{}, max: max}
}

func (r *recentSet) seen(k string) bool {
	if _, ok := r.cur[k]; ok {
		return true
	}
	if _, ok := r.prev[k]; ok {
		return true
	}
	if len(r.cur) >= r.max {
		r.prev, r.cur = r.cur, map[string]struct{}{}
	}
	r.cur[k] = struct{}{}
	return false
}
