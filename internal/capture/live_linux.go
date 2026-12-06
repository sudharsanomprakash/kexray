//go:build linux

package capture

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

const ethPAll = 0x0003

// Live captures on an AF_PACKET socket in cooked (SOCK_DGRAM) mode, which
// delivers packets starting at the IP header for every interface type
// (Ethernet, veth, loopback, tunnels, WireGuard). A classic BPF filter keeps
// only TCP in the kernel.
type Live struct {
	fd  int
	buf []byte
}

// tcpOnly is: accept IPv4 with proto 6 or IPv6 with next-header 6.
var tcpOnly = []syscall.SockFilter{
	{Code: 0x30, K: 0},                  // 0: ldb [0]
	{Code: 0x54, K: 0xf0},               // 1: and #0xf0
	{Code: 0x15, Jt: 0, Jf: 2, K: 0x40}, // 2: jeq #0x40 ? 3 : 5
	{Code: 0x30, K: 9},                  // 3: ldb [9]
	{Code: 0x15, Jt: 3, Jf: 4, K: 6},    // 4: jeq #6 ? 8 : 9
	{Code: 0x15, Jt: 0, Jf: 3, K: 0x60}, // 5: jeq #0x60 ? 6 : 9
	{Code: 0x30, K: 6},                  // 6: ldb [6]
	{Code: 0x15, Jt: 0, Jf: 1, K: 6},    // 7: jeq #6 ? 8 : 9
	{Code: 0x06, K: 1 << 18},            // 8: ret #262144
	{Code: 0x06, K: 0},                  // 9: ret #0
}

// OpenLive opens a capture on iface ("any" for all interfaces). Requires
// CAP_NET_RAW.
func OpenLive(iface string) (*Live, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			return nil, fmt.Errorf("opening AF_PACKET socket: %w (needs CAP_NET_RAW; run as root or grant the capability)", err)
		}
		return nil, fmt.Errorf("opening AF_PACKET socket: %w", err)
	}
	cleanup := func(e error) (*Live, error) {
		syscall.Close(fd)
		return nil, e
	}
	if err := syscall.AttachLsf(fd, tcpOnly); err != nil {
		return cleanup(fmt.Errorf("attaching BPF filter: %w", err))
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 16<<20)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16<<20)
	tv := syscall.NsecToTimeval(int64(500 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return cleanup(err)
	}
	if iface != "" && iface != "any" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return cleanup(err)
		}
		sa := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifi.Index}
		if err := syscall.Bind(fd, sa); err != nil {
			return cleanup(fmt.Errorf("binding to %s: %w", iface, err))
		}
	}
	return &Live{fd: fd, buf: make([]byte, 1<<18)}, nil
}

// Next implements Source.
func (l *Live) Next() ([]byte, time.Time, error) {
	for {
		n, _, err := syscall.Recvfrom(l.fd, l.buf, 0)
		now := time.Now()
		switch {
		case err == nil:
			return l.buf[:n], now, nil
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EWOULDBLOCK):
			return nil, now, nil
		case errors.Is(err, syscall.EINTR):
			continue
		default:
			return nil, now, err
		}
	}
}

// Close implements Source.
func (l *Live) Close() error { return syscall.Close(l.fd) }

func htons(v uint16) uint16 { return v<<8 | v>>8 }
