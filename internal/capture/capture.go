// Package capture provides packet sources: live AF_PACKET capture on Linux
// and pcap files.
package capture

import (
	"io"
	"os"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/netparse"
)

// Source yields IP-layer packets. Next returns (nil, now, nil) on a read
// timeout so callers can do periodic work.
type Source interface {
	Next() ([]byte, time.Time, error)
	Close() error
}

// PcapFile reads a classic pcap file.
type PcapFile struct {
	f *os.File
	r *netparse.PcapReader
}

// OpenPcap opens a pcap file ("-" for stdin).
func OpenPcap(path string) (*PcapFile, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		if f, err = os.Open(path); err != nil {
			return nil, err
		}
	}
	r, err := netparse.NewPcapReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &PcapFile{f: f, r: r}, nil
}

// Next implements Source; it returns io.EOF at end of file.
func (p *PcapFile) Next() ([]byte, time.Time, error) {
	b, ts, err := p.r.Next()
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return b, ts, err
}

// Close implements Source.
func (p *PcapFile) Close() error { return p.f.Close() }
