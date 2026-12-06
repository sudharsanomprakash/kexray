// Package tlstest produces real TLS handshake byte streams from Go's
// crypto/tls stack, for tests and for the offline demo.
package tlstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"time"
)

// KeyType selects the server certificate key algorithm.
type KeyType int

const (
	ECDSAP256 KeyType = iota
	RSA2048
)

// Certificate returns a fresh self-signed certificate for host.
func Certificate(host string, kt KeyType) (tls.Certificate, error) {
	var priv any
	var pub any
	switch kt {
	case RSA2048:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv, pub = k, &k.PublicKey
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv, pub = k, &k.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// Streams are the two directions of a recorded TLS connection.
type Streams struct {
	ClientToServer []byte
	ServerToClient []byte
	// Negotiated is the client's view of the connection, for test oracles.
	Negotiated tls.ConnectionState
}

// Record runs a TLS handshake between client and server configs over a
// loopback TCP connection and returns the raw bytes each side sent.
func Record(client, server *tls.Config) (*Streams, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	type result struct {
		rec *recordingConn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		rec := &recordingConn{Conn: c}
		srv := tls.Server(rec, server)
		err = srv.Handshake()
		if err == nil {
			buf := make([]byte, 1024)
			for {
				if _, err := srv.Read(buf); err != nil {
					break
				}
			}
		}
		done <- result{rec: rec, err: err}
	}()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(conn, client)
	cerr := cli.Handshake()
	state := cli.ConnectionState()
	if cerr == nil {
		_, cerr = cli.Write([]byte("ping"))
	}
	cli.Close()
	res := <-done
	if cerr != nil {
		return nil, cerr
	}
	if res.err != nil {
		return nil, res.err
	}
	res.rec.mu.Lock()
	defer res.rec.mu.Unlock()
	return &Streams{ClientToServer: res.rec.in, ServerToClient: res.rec.out, Negotiated: state}, nil
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	in  []byte
	out []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.in = append(c.in, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.out = append(c.out, p[:n]...)
	c.mu.Unlock()
	return n, err
}
