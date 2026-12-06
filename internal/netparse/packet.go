// Package netparse decodes the IPv4/IPv6/TCP headers kexray needs and reads
// classic pcap files. It is deliberately small and allocation-light.
package netparse

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// TCPSegment is a decoded TCP segment.
type TCPSegment struct {
	Src, Dst           netip.AddrPort
	Seq                uint32
	SYN, ACK, FIN, RST bool
	Payload            []byte
}

var errNotTCP = errors.New("not a TCP packet")

// DecodeIP decodes a packet starting at the IP header.
func DecodeIP(b []byte) (TCPSegment, error) {
	if len(b) < 1 {
		return TCPSegment{}, errNotTCP
	}
	switch b[0] >> 4 {
	case 4:
		return decodeIPv4(b)
	case 6:
		return decodeIPv6(b)
	}
	return TCPSegment{}, errNotTCP
}

func decodeIPv4(b []byte) (TCPSegment, error) {
	if len(b) < 20 {
		return TCPSegment{}, errNotTCP
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl || b[9] != 6 {
		return TCPSegment{}, errNotTCP
	}
	// Skip non-first fragments and anything with MF set.
	if frag := binary.BigEndian.Uint16(b[6:8]); frag&0x3fff != 0 {
		return TCPSegment{}, errNotTCP
	}
	end := int(binary.BigEndian.Uint16(b[2:4]))
	if end == 0 || end > len(b) { // TSO/GRO packets may carry total length 0
		end = len(b)
	}
	if end < ihl {
		return TCPSegment{}, errNotTCP
	}
	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	return decodeTCP(b[ihl:end], src, dst)
}

func decodeIPv6(b []byte) (TCPSegment, error) {
	if len(b) < 40 {
		return TCPSegment{}, errNotTCP
	}
	next := b[6]
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	end := 40 + plen
	if plen == 0 || end > len(b) {
		end = len(b)
	}
	src := netip.AddrFrom16([16]byte(b[8:24]))
	dst := netip.AddrFrom16([16]byte(b[24:40]))
	off := 40
	for i := 0; i < 8; i++ {
		switch next {
		case 6:
			return decodeTCP(b[off:end], src, dst)
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if off+8 > end {
				return TCPSegment{}, errNotTCP
			}
			next = b[off]
			off += 8 + int(b[off+1])*8
		default:
			return TCPSegment{}, errNotTCP
		}
	}
	return TCPSegment{}, errNotTCP
}

func decodeTCP(b []byte, src, dst netip.Addr) (TCPSegment, error) {
	if len(b) < 20 {
		return TCPSegment{}, errNotTCP
	}
	doff := int(b[12]>>4) * 4
	if doff < 20 || doff > len(b) {
		return TCPSegment{}, errNotTCP
	}
	flags := b[13]
	return TCPSegment{
		Src:     netip.AddrPortFrom(src, binary.BigEndian.Uint16(b[0:2])),
		Dst:     netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[2:4])),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		FIN:     flags&0x01 != 0,
		SYN:     flags&0x02 != 0,
		RST:     flags&0x04 != 0,
		ACK:     flags&0x10 != 0,
		Payload: b[doff:],
	}, nil
}

// BuildIPv4TCP builds a minimal IPv4+TCP packet. Used by tests and the demo
// to drive the real decode path with synthetic segments.
func BuildIPv4TCP(src, dst netip.AddrPort, seq uint32, flags byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	s4, d4 := src.Addr().As4(), dst.Addr().As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	t := pkt[20:]
	binary.BigEndian.PutUint16(t[0:2], src.Port())
	binary.BigEndian.PutUint16(t[2:4], dst.Port())
	binary.BigEndian.PutUint32(t[4:8], seq)
	t[12] = 5 << 4
	t[13] = flags
	copy(t[20:], payload)
	return pkt
}

// TCP flag bits for BuildIPv4TCP.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagACK = 0x10
	FlagPSH = 0x08
)
