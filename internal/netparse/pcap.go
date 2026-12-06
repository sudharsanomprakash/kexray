package netparse

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Link types we understand (https://www.tcpdump.org/linktypes.html).
const (
	linkNull     = 0
	linkEthernet = 1
	linkRaw      = 101
	linkRawAlt   = 12
	linkIPv4     = 228
	linkIPv6     = 229
	linkSLL      = 113
	linkSLL2     = 276
)

// PcapReader reads classic libpcap files (not pcapng).
type PcapReader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	nano     bool
	linkType uint32
	hdr      [16]byte
	buf      []byte
}

// NewPcapReader parses the pcap global header.
func NewPcapReader(r io.Reader) (*PcapReader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var gh [24]byte
	if _, err := io.ReadFull(br, gh[:]); err != nil {
		return nil, fmt.Errorf("reading pcap header: %w", err)
	}
	p := &PcapReader{r: br}
	switch {
	case binary.LittleEndian.Uint32(gh[0:4]) == 0xa1b2c3d4:
		p.order = binary.LittleEndian
	case binary.BigEndian.Uint32(gh[0:4]) == 0xa1b2c3d4:
		p.order = binary.BigEndian
	case binary.LittleEndian.Uint32(gh[0:4]) == 0xa1b23c4d:
		p.order, p.nano = binary.LittleEndian, true
	case binary.BigEndian.Uint32(gh[0:4]) == 0xa1b23c4d:
		p.order, p.nano = binary.BigEndian, true
	case binary.BigEndian.Uint32(gh[0:4]) == 0x0a0d0d0a:
		return nil, errors.New("pcapng is not supported yet; convert with: editcap -F pcap in.pcapng out.pcap")
	default:
		return nil, errors.New("not a pcap file")
	}
	p.linkType = p.order.Uint32(gh[20:24]) & 0x0fffffff
	switch p.linkType {
	case linkNull, linkEthernet, linkRaw, linkRawAlt, linkIPv4, linkIPv6, linkSLL, linkSLL2:
	default:
		return nil, fmt.Errorf("unsupported pcap link type %d", p.linkType)
	}
	return p, nil
}

// Next returns the next packet as an IP-layer slice (valid until the next
// call) and its timestamp. Non-IP frames are skipped.
func (p *PcapReader) Next() ([]byte, time.Time, error) {
	for {
		if _, err := io.ReadFull(p.r, p.hdr[:]); err != nil {
			return nil, time.Time{}, err
		}
		sec := p.order.Uint32(p.hdr[0:4])
		frac := p.order.Uint32(p.hdr[4:8])
		n := p.order.Uint32(p.hdr[8:12])
		if n > 1<<18 {
			return nil, time.Time{}, fmt.Errorf("pcap record too large (%d bytes)", n)
		}
		if cap(p.buf) < int(n) {
			p.buf = make([]byte, n)
		}
		data := p.buf[:n]
		if _, err := io.ReadFull(p.r, data); err != nil {
			return nil, time.Time{}, err
		}
		ts := time.Unix(int64(sec), int64(frac)*1000)
		if p.nano {
			ts = time.Unix(int64(sec), int64(frac))
		}
		if ip := p.stripLink(data); ip != nil {
			return ip, ts, nil
		}
	}
}

func (p *PcapReader) stripLink(b []byte) []byte {
	switch p.linkType {
	case linkRaw, linkRawAlt, linkIPv4, linkIPv6:
		return b
	case linkNull:
		if len(b) < 4 {
			return nil
		}
		return b[4:]
	case linkEthernet:
		if len(b) < 14 {
			return nil
		}
		et, off := binary.BigEndian.Uint16(b[12:14]), 14
		for (et == 0x8100 || et == 0x88a8) && len(b) >= off+4 {
			et, off = binary.BigEndian.Uint16(b[off+2:off+4]), off+4
		}
		if et != 0x0800 && et != 0x86dd {
			return nil
		}
		return b[off:]
	case linkSLL:
		if len(b) < 16 {
			return nil
		}
		if et := binary.BigEndian.Uint16(b[14:16]); et != 0x0800 && et != 0x86dd {
			return nil
		}
		return b[16:]
	case linkSLL2:
		if len(b) < 20 {
			return nil
		}
		if et := binary.BigEndian.Uint16(b[0:2]); et != 0x0800 && et != 0x86dd {
			return nil
		}
		return b[20:]
	}
	return nil
}

// PcapWriter writes raw-IP classic pcap files.
type PcapWriter struct{ w io.Writer }

// NewPcapWriter writes a pcap global header with LINKTYPE_RAW.
func NewPcapWriter(w io.Writer) (*PcapWriter, error) {
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 1<<18)
	binary.LittleEndian.PutUint32(gh[20:24], linkRaw)
	_, err := w.Write(gh[:])
	return &PcapWriter{w: w}, err
}

// Write appends one IP packet.
func (pw *PcapWriter) Write(ts time.Time, ip []byte) error {
	var h [16]byte
	binary.LittleEndian.PutUint32(h[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(h[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(ip)))
	binary.LittleEndian.PutUint32(h[12:16], uint32(len(ip)))
	if _, err := pw.w.Write(h[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(ip)
	return err
}
