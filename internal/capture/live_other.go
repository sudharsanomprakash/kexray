//go:build !linux

package capture

import (
	"errors"
	"time"
)

// Live is only implemented on Linux.
type Live struct{}

// OpenLive returns an error on non-Linux platforms; use pcap files instead.
func OpenLive(string) (*Live, error) {
	return nil, errors.New("live capture requires Linux; use `kexray analyze FILE.pcap` instead")
}

// Next implements Source.
func (*Live) Next() ([]byte, time.Time, error) { return nil, time.Now(), errors.New("unsupported") }

// Close implements Source.
func (*Live) Close() error { return nil }
