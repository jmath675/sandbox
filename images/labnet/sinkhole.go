package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Pod-local ports. The node redirects everything else here (see cluster.py).
const (
	tcpPort = 15000
	udpPort = 15001
	dnsPort = 15053

	maxData  = 256 << 10
	maxConns = 512
)

type event struct {
	Time  string `json:"time"`
	Event string `json:"event"`
	Proto string `json:"proto,omitempty"`
	Src   string `json:"src,omitempty"`
	Port  int    `json:"port,omitempty"`
	Conn  uint64 `json:"conn,omitempty"`
	Name  string `json:"name,omitempty"`
	QType string `json:"qtype,omitempty"`
	TLS   bool   `json:"tls,omitempty"`
	Data  string `json:"data,omitempty"` // base64
	Trunc bool   `json:"truncated,omitempty"`
	Error string `json:"error,omitempty"`
	PEM   string `json:"pem,omitempty"`
}

var (
	logMu  sync.Mutex
	logEnc = json.NewEncoder(os.Stdout)
)

func emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	logMu.Lock()
	defer logMu.Unlock()
	logEnc.Encode(e)
}

func itoa(i int) string { return strconv.Itoa(i) }

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	leaf *ecdsa.PrivateKey
}

// newAuthority makes a CA that lives only in this process's memory.
func newAuthority() (*authority, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "audit-lab sinkhole CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &authority{cert, key, leaf}, string(p), nil
}

func (a *authority) certFor(name string, ip net.IP) (*tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "audit-lab sinkhole"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{ip},
	}
	if name != "" {
		t.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, a.cert, &a.leaf.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: a.leaf}, nil
}

// originalPort recovers the port the client dialled, before the redirect.
func originalPort(c *net.TCPConn) int {
	port := c.LocalAddr().(*net.TCPAddr).Port
	raw, err := c.SyscallConn()
	if err != nil {
		return port
	}
	raw.Control(func(fd uintptr) {
		var sa [16]byte
		n := uint32(len(sa))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_IP, 80, // SO_ORIGINAL_DST
			uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&n)), 0)
		if e == 0 {
			port = int(binary.BigEndian.Uint16(sa[2:]))
		}
	})
	return port
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func isHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "PATCH ", "DELETE ", "OPTIONS "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

// drain collects what the client sends, answering HTTP so that multi-step
// clients carry on and reveal more.
func drain(c net.Conn) (data []byte, truncated bool) {
	buf := make([]byte, 32<<10)
	wait, replied := 10*time.Second, 0
	for {
		c.SetDeadline(time.Now().Add(wait))
		n, err := c.Read(buf)
		if n > 0 {
			if room := maxData - len(data); n > room {
				data, truncated = append(data, buf[:room]...), true
				return
			}
			data = append(data, buf[:n]...)
			if isHTTP(data) && bytes.Contains(bytes.ToLower(buf[:n]), []byte("100-continue")) {
				io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
			}
			wait = 700 * time.Millisecond
		}
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && isHTTP(data) && len(data) > replied {
			replied = len(data)
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"); werr == nil {
				return
			}
		}
		return
	}
}

func (a *authority) handle(c *net.TCPConn, id uint64) {
	defer c.Close()
	port, src := originalPort(c), c.RemoteAddr().String()
	base := event{Proto: "tcp", Src: src, Port: port, Conn: id}
	e := base
	e.Event = "connect"
	emit(e)

	r := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	first, err := r.Peek(1)
	var conn net.Conn = peeked{c, r}
	e = base
	e.Event = "data"
	if err == nil && first[0] == 0x16 {
		e.TLS = true
		local := c.LocalAddr().(*net.TCPAddr).IP
		t := tls.Server(conn, &tls.Config{
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				e.Name = h.ServerName
				return a.certFor(h.ServerName, local)
			},
		})
		if err := t.Handshake(); err != nil {
			e.Error = "TLS handshake: " + err.Error() // usually the client's own CA roots
			emit(e)
			return
		}
		conn = t
	}
	data, trunc := drain(conn)
	if len(data) > 0 || e.TLS {
		e.Data, e.Trunc = base64.StdEncoding.EncodeToString(data), trunc
		emit(e)
	}
}

func serveDNS(pc net.PacketConn, ip net.IP) {
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		q, err := parseQuestion(buf[:n])
		if err != nil {
			emit(event{Event: "data", Proto: "udp", Src: src.String(), Port: 53, Data: base64.StdEncoding.EncodeToString(buf[:n])})
			continue
		}
		emit(event{Event: "dns", Proto: "udp", Src: src.String(), Port: 53, Name: q.name, QType: typeName(q.qtype)})
		pc.WriteTo(answer(buf[:n], q, ip), src)
	}
}

func sinkhole() error {
	ip := net.ParseIP(os.Getenv("POD_IP"))
	if ip == nil {
		return errors.New("POD_IP is not set")
	}
	ca, caPEM, err := newAuthority()
	if err != nil {
		return err
	}
	dns, err := net.ListenPacket("udp4", ":"+itoa(dnsPort))
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp4", ":"+itoa(udpPort))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", ":"+itoa(tcpPort))
	if err != nil {
		return err
	}
	go serveDNS(dns, ip)
	go func() {
		buf := make([]byte, 65535)
		for {
			if n, src, err := udp.ReadFrom(buf); err == nil {
				emit(event{Event: "data", Proto: "udp", Src: src.String(), Data: base64.StdEncoding.EncodeToString(buf[:n])})
			}
		}
	}()
	emit(event{Event: "ready", PEM: caPEM})
	slots := make(chan struct{}, maxConns)
	for id := uint64(1); ; id++ {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			ca.handle(c.(*net.TCPConn), id)
		}()
	}
}
