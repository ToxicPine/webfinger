package tailnet

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const proxyHeaderTimeout = 5 * time.Second

// ProxyListener accepts connections that tailscaled forwards from a Service
// over loopback, each prefixed with a PROXY protocol v1 header naming the
// tailnet source. Conns report that source as RemoteAddr; a connection with
// a missing or malformed header fails its first read.
type ProxyListener struct{ net.Listener }

func (l ProxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c}, nil
}

type proxyConn struct {
	net.Conn
	once   sync.Once
	reader *bufio.Reader
	source net.Addr
	err    error
}

// The header is read lazily, on the connection's own goroutine.
func (c *proxyConn) readHeader() error {
	c.once.Do(func() {
		c.source = invalidAddr{}
		if a, ok := c.Conn.RemoteAddr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
			c.err = errors.New("proxy: connection not from loopback")
			return
		}
		c.Conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		defer c.Conn.SetReadDeadline(time.Time{})
		c.reader = bufio.NewReaderSize(c.Conn, 128)
		line, err := c.reader.ReadSlice('\n') // v1 headers are at most 107 bytes
		if err != nil {
			c.err = errors.New("proxy: missing header")
			return
		}
		src, err := parseProxyV1(string(line))
		if err != nil {
			c.err = err
			return
		}
		c.source = net.TCPAddrFromAddrPort(src)
	})
	return c.err
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if err := c.readHeader(); err != nil {
		return 0, err
	}
	return c.reader.Read(b)
}

func (c *proxyConn) RemoteAddr() net.Addr {
	c.readHeader()
	return c.source
}

// parseProxyV1 parses "PROXY TCP4|TCP6 <src> <dst> <sport> <dport>\r\n".
func parseProxyV1(line string) (netip.AddrPort, error) {
	f := strings.Split(strings.TrimSuffix(line, "\r\n"), " ")
	if len(f) != 6 || f[0] != "PROXY" || (f[1] != "TCP4" && f[1] != "TCP6") {
		return netip.AddrPort{}, errors.New("proxy: malformed header")
	}
	ip, err := netip.ParseAddr(f[2])
	port, perr := strconv.ParseUint(f[4], 10, 16)
	if err != nil || perr != nil || ip.Is4() != (f[1] == "TCP4") {
		return netip.AddrPort{}, errors.New("proxy: malformed source")
	}
	return netip.AddrPortFrom(ip, uint16(port)), nil
}

// invalidAddr is the RemoteAddr of a connection without a valid header; no
// WhoIs lookup accepts it.
type invalidAddr struct{}

func (invalidAddr) Network() string { return "invalid" }
func (invalidAddr) String() string  { return "invalid" }
