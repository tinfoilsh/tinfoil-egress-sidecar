// Package proxy is an HTTP proxy that opens tunnels (CONNECT) and nothing
// else, to public addresses on the ports it is given, through one way out.
package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"code.dny.dev/ssrf"
)

const (
	// HealthPath answers whether the way out is ready.
	HealthPath = "/healthz"
	// maxConnections bounds the connections relayed at once.
	maxConnections = 1024
	// connectTimeout bounds finding a destination and reaching it.
	connectTimeout = 20 * time.Second
	// idleTimeout ends a connection neither side has sent on for this long.
	idleTimeout      = 30 * time.Minute
	relayBufferBytes = 32 << 10
	portBits         = 16
	established      = "HTTP/1.1 200 Connection Established\r\n\r\n"
)

// Egress is the proxy's only way out. The proxy resolves no name and opens
// no connection but through it.
type Egress interface {
	// Ready is whether connections can leave now.
	Ready() bool
	Lookup(ctx context.Context, host string) ([]netip.Addr, error)
	Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

// Proxy serves CONNECT requests. It records no destination.
type Proxy struct {
	egress Egress
	ports  []uint16
	guard  *ssrf.Guardian
	slots  chan struct{}
	idle   time.Duration
	log    *slog.Logger
	// closing ends with the proxy, and with it the requests still
	// connecting.
	closing context.Context
	close   context.CancelFunc

	mu      sync.Mutex
	closed  bool
	relayed map[net.Conn]net.Conn
	serving sync.WaitGroup
}

// New makes a proxy that reaches the given ports of public addresses.
func New(egress Egress, ports []uint16, log *slog.Logger) *Proxy {
	closing, cancel := context.WithCancel(context.Background())
	return &Proxy{
		egress:  egress,
		ports:   ports,
		guard:   ssrf.New(),
		slots:   make(chan struct{}, maxConnections),
		idle:    idleTimeout,
		log:     log,
		closing: closing,
		close:   cancel,
		relayed: make(map[net.Conn]net.Conn),
	}
}

// Close ends every connection the proxy relays and waits for their requests
// to return, after which nothing of the proxy's uses its way out. Requests
// that arrive later are refused.
func (p *Proxy) Close() {
	p.close()
	p.mu.Lock()
	p.closed = true
	for client, upstream := range p.relayed {
		client.Close()
		upstream.Close()
	}
	p.mu.Unlock()
	p.serving.Wait()
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.Method == http.MethodGet && r.URL.Host == "" && r.URL.Path == HealthPath:
		if !p.egress.Ready() {
			refuse(w, http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		w.Header().Set("Allow", http.MethodConnect)
		refuse(w, http.StatusMethodNotAllowed)
	}
}

func refuse(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, portText, err := net.SplitHostPort(r.URL.Host)
	if err != nil || host == "" {
		refuse(w, http.StatusBadRequest)
		return
	}
	port, err := strconv.ParseUint(portText, 10, portBits)
	if err != nil {
		refuse(w, http.StatusBadRequest)
		return
	}
	if !slices.Contains(p.ports, uint16(port)) {
		refuse(w, http.StatusForbidden)
		return
	}
	if !p.egress.Ready() || !p.begin() {
		refuse(w, http.StatusServiceUnavailable)
		return
	}
	defer p.serving.Done()
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		refuse(w, http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), connectTimeout)
	unhook := context.AfterFunc(p.closing, cancel)
	upstream, status := p.reach(ctx, host, uint16(port))
	unhook()
	cancel()
	if upstream == nil {
		refuse(w, status)
		return
	}
	defer upstream.Close()

	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		p.log.Error("taking over a connection", "error", err)
		refuse(w, http.StatusInternalServerError)
		return
	}
	defer client.Close()
	if !p.track(client, upstream) {
		return
	}
	defer p.forget(client)
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	if _, err := client.Write([]byte(established)); err != nil {
		return
	}
	relay(client, buffered, upstream, p.idle)
}

// begin counts a request among those Close waits for, unless the proxy has
// closed.
func (p *Proxy) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.serving.Add(1)
	return true
}

// track records a pair of connections for Close to end, unless the proxy
// has closed.
func (p *Proxy) track(client, upstream net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.relayed[client] = upstream
	return true
}

func (p *Proxy) forget(client net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.relayed, client)
}

// reach connects to a public address of host, or says with an HTTP status
// why it did not: the host has none, or none could be found or reached.
func (p *Proxy) reach(ctx context.Context, host string, port uint16) (net.Conn, int) {
	addrs, err := p.egress.Lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, unreachable(ctx)
	}
	public := false
	for _, addr := range addrs {
		if p.guard.SafeAddr(addr) != nil {
			continue
		}
		public = true
		if conn, err := p.egress.Dial(ctx, netip.AddrPortFrom(addr, port)); err == nil {
			return conn, http.StatusOK
		}
	}
	if !public {
		return nil, http.StatusForbidden
	}
	return nil, unreachable(ctx)
}

func unreachable(ctx context.Context) int {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

// relay copies between the two connections until both directions end, or
// neither has carried anything for idle. fromClient holds what the server
// read of the client's connection beyond its request.
func relay(client net.Conn, fromClient io.Reader, upstream net.Conn, idle time.Duration) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var directions sync.WaitGroup
	directions.Go(func() { pipe(upstream, client, fromClient, &last, idle) })
	directions.Go(func() { pipe(client, upstream, upstream, &last, idle) })
	directions.Wait()
}

// pipe copies one direction. When its source ends cleanly it ends only the
// destination's sending half, so the other direction can finish; otherwise
// it closes both connections.
func pipe(dst, src net.Conn, from io.Reader, last *atomic.Int64, idle time.Duration) {
	if err := copyUntilIdle(dst, src, from, last, idle); err == nil {
		if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
			return
		}
	}
	dst.Close()
	src.Close()
}

// copyUntilIdle copies from src, read through from, to dst until src ends
// (nil), fails, or the pair of connections has been idle too long.
func copyUntilIdle(dst, src net.Conn, from io.Reader, last *atomic.Int64, idle time.Duration) error {
	buffer := make([]byte, relayBufferBytes)
	for {
		if err := src.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return err
		}
		n, err := from.Read(buffer)
		if n > 0 {
			last.Store(time.Now().UnixNano())
			if err := dst.SetWriteDeadline(time.Now().Add(idle)); err != nil {
				return err
			}
			if _, err := dst.Write(buffer[:n]); err != nil {
				return err
			}
		}
		var timeout net.Error
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return nil
		case errors.As(err, &timeout) && timeout.Timeout() && time.Since(time.Unix(0, last.Load())) < idle:
			// The other direction is in use.
		default:
			return err
		}
	}
}
