package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDatagramSize    = 65507
	maxOutboundTunnels = 16
	maxInboundTunnels  = 32
	queuedDatagrams    = 64
)

var (
	errInvalidOnion = errors.New("target must be a v3 .onion address on the configured p2p port")
	errTunnelLimit  = errors.New("outbound tunnel limit reached")
)

func writeFrame(writer io.Writer, payload []byte) error {
	if len(payload) > maxDatagramSize {
		return fmt.Errorf("datagram is too large: %d", len(payload))
	}
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(payload)))
	if err := writeAll(writer, size[:]); err != nil {
		return err
	}
	return writeAll(writer, payload)
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	return nil
}

func readFrame(reader io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(reader, size[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length > maxDatagramSize {
		return nil, fmt.Errorf("framed datagram is too large: %d", length)
	}
	payload := make([]byte, length)
	_, err := io.ReadFull(reader, payload)
	return payload, err
}

func bridgeTCPToUDP(ctx context.Context, stream net.Conn, target string, idle time.Duration) error {
	datagrams, err := net.Dial("udp", target)
	if err != nil {
		return fmt.Errorf("connect local UDP target: %w", err)
	}
	defer datagrams.Close()
	defer stream.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.Close()
			_ = datagrams.Close()
		case <-done:
		}
	}()
	defer close(done)

	errors := make(chan error, 2)
	go func() {
		for {
			_ = stream.SetReadDeadline(time.Now().Add(idle))
			payload, err := readFrame(stream)
			if err == nil {
				_ = datagrams.SetWriteDeadline(time.Now().Add(idle))
				_, err = datagrams.Write(payload)
			}
			if err != nil {
				errors <- err
				return
			}
		}
	}()
	go func() {
		buffer := make([]byte, maxDatagramSize)
		for {
			_ = datagrams.SetReadDeadline(time.Now().Add(idle))
			n, err := datagrams.Read(buffer)
			if err == nil {
				_ = stream.SetWriteDeadline(time.Now().Add(idle))
				err = writeFrame(stream, buffer[:n])
			}
			if err != nil {
				errors <- err
				return
			}
		}
	}()
	err = <-errors
	_ = stream.Close()
	_ = datagrams.Close()
	<-errors
	return err
}

func (s *Service) serveP2P(ctx context.Context, listener net.Listener) error {
	limit := make(chan struct{}, maxInboundTunnels)
	for {
		stream, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case limit <- struct{}{}:
			go func() {
				defer func() { <-limit }()
				_ = bridgeTCPToUDP(ctx, stream, s.cfg.P2PTargetAddr, s.tunnelIdle)
			}()
		default:
			_ = stream.Close()
		}
	}
}

type tunnelManager struct {
	mu      sync.Mutex
	tunnels map[string]*outboundTunnel
	socks   string
	port    int
	maximum int
	idle    time.Duration
	retry   time.Duration
	ctx     context.Context
	cancel  context.CancelFunc
	dial    func(context.Context, string, string, time.Duration) (net.Conn, error)
}

func newTunnelManager(socks string, port int, idle time.Duration) *tunnelManager {
	ctx, cancel := context.WithCancel(context.Background())
	manager := &tunnelManager{
		tunnels: make(map[string]*outboundTunnel),
		socks:   socks, port: port, maximum: maxOutboundTunnels,
		idle: idle, retry: 250 * time.Millisecond,
		ctx: ctx, cancel: cancel, dial: socks5Dial,
	}
	go manager.removeIdle()
	return manager
}

func (m *tunnelManager) connect(ctx context.Context, onion string) (string, error) {
	if err := validateOnionTarget(onion, m.port); err != nil {
		return "", err
	}
	m.mu.Lock()
	if existing := m.tunnels[onion]; existing != nil {
		m.mu.Unlock()
		return existing.waitReady(ctx)
	}
	if len(m.tunnels) >= m.maximum {
		m.mu.Unlock()
		return "", errTunnelLimit
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	tunnelCtx, cancel := context.WithCancel(m.ctx)
	tunnel := &outboundTunnel{
		onion: onion, udp: udp, packets: make(chan []byte, queuedDatagrams),
		ctx: tunnelCtx, cancel: cancel, ready: make(chan struct{}), manager: m,
	}
	tunnel.touch()
	m.tunnels[onion] = tunnel
	m.mu.Unlock()
	go tunnel.run()
	address, err := tunnel.waitReady(ctx)
	if err != nil {
		tunnel.close()
	}
	return address, err
}

func (m *tunnelManager) remove(onion string, tunnel *outboundTunnel) {
	m.mu.Lock()
	if m.tunnels[onion] == tunnel {
		delete(m.tunnels, onion)
	}
	m.mu.Unlock()
}

func (m *tunnelManager) removeIdle() {
	interval := time.Minute
	if m.idle < interval {
		interval = m.idle / 2
	}
	if interval <= 0 {
		interval = time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for onion, tunnel := range m.tunnels {
				if now.Sub(time.Unix(0, tunnel.lastActivity.Load())) > m.idle {
					delete(m.tunnels, onion)
					tunnel.close()
				}
			}
			m.mu.Unlock()
		}
	}
}

func (m *tunnelManager) close() {
	m.cancel()
	m.mu.Lock()
	for onion, tunnel := range m.tunnels {
		delete(m.tunnels, onion)
		tunnel.close()
	}
	m.mu.Unlock()
}

type outboundTunnel struct {
	onion        string
	udp          *net.UDPConn
	packets      chan []byte
	ctx          context.Context
	cancel       context.CancelFunc
	manager      *tunnelManager
	ready        chan struct{}
	readyOnce    sync.Once
	readyErr     error
	closeOnce    sync.Once
	peerMu       sync.RWMutex
	peer         *net.UDPAddr
	lastActivity atomic.Int64
}

func (t *outboundTunnel) touch() { t.lastActivity.Store(time.Now().UnixNano()) }

func (t *outboundTunnel) waitReady(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-t.ready:
		if t.readyErr != nil {
			return "", t.readyErr
		}
		return t.udp.LocalAddr().String(), nil
	}
}

func (t *outboundTunnel) setReady(err error) {
	t.readyOnce.Do(func() {
		t.readyErr = err
		close(t.ready)
	})
}

func (t *outboundTunnel) close() {
	t.closeOnce.Do(func() {
		t.cancel()
		_ = t.udp.Close()
	})
}

func (t *outboundTunnel) run() {
	defer t.manager.remove(t.onion, t)
	defer t.close()
	go t.readLocal()
	first := true
	backoff := t.manager.retry
	for {
		stream, err := t.manager.dial(t.ctx, t.manager.socks, t.onion, 15*time.Second)
		if first {
			t.setReady(err)
			first = false
			if err != nil {
				return
			}
		}
		if err == nil {
			backoff = t.manager.retry
			_ = t.session(stream)
		}
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(backoff):
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		}
	}
}

func (t *outboundTunnel) readLocal() {
	buffer := make([]byte, maxDatagramSize)
	for {
		n, peer, err := t.udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		t.peerMu.Lock()
		if t.peer == nil {
			t.peer = peer
		} else if t.peer.Port != peer.Port || !t.peer.IP.Equal(peer.IP) || t.peer.Zone != peer.Zone {
			t.peerMu.Unlock()
			continue
		}
		t.peerMu.Unlock()
		t.touch()
		payload := append([]byte(nil), buffer[:n]...)
		select {
		case t.packets <- payload:
		default:
		}
	}
}

func (t *outboundTunnel) session(stream net.Conn) error {
	errors := make(chan error, 2)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				errors <- net.ErrClosed
				return
			case <-t.ctx.Done():
				errors <- t.ctx.Err()
				return
			case payload := <-t.packets:
				_ = stream.SetWriteDeadline(time.Now().Add(t.manager.idle))
				if err := writeFrame(stream, payload); err != nil {
					errors <- err
					return
				}
			}
		}
	}()
	go func() {
		for {
			_ = stream.SetReadDeadline(time.Now().Add(t.manager.idle))
			payload, err := readFrame(stream)
			if err == nil {
				t.peerMu.RLock()
				peer := t.peer
				t.peerMu.RUnlock()
				if peer != nil {
					_, err = t.udp.WriteToUDP(payload, peer)
					t.touch()
				}
			}
			if err != nil {
				errors <- err
				return
			}
		}
	}()
	err := <-errors
	close(done)
	_ = stream.Close()
	<-errors
	return err
}

func validateOnionTarget(target string, port int) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil || !onionPattern.MatchString(strings.ToLower(host)) || host != strings.ToLower(host) || portText != strconv.Itoa(port) {
		return errInvalidOnion
	}
	return nil
}

func socks5Dial(ctx context.Context, socksAddress, target string, timeout time.Duration) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || len(host) > 255 {
		return nil, errInvalidOnion
	}
	dialer := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", socksAddress)
	if err != nil {
		return nil, fmt.Errorf("connect Tor SOCKS proxy: %w", err)
	}
	fail := func(err error) (net.Conn, error) { connection.Close(); return nil, err }
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if err = writeAll(connection, []byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	response := make([]byte, 4)
	if _, err = io.ReadFull(connection, response[:2]); err != nil || response[0] != 5 || response[1] != 0 {
		if err == nil {
			err = errors.New("Tor SOCKS proxy rejected authentication")
		}
		return fail(err)
	}
	request := []byte{5, 1, 0, 3, byte(len(host))}
	request = append(request, host...)
	request = append(request, byte(port>>8), byte(port))
	if err = writeAll(connection, request); err != nil {
		return fail(err)
	}
	if _, err = io.ReadFull(connection, response); err != nil || response[0] != 5 || response[1] != 0 {
		if err == nil {
			err = fmt.Errorf("Tor SOCKS CONNECT failed with code %d", response[1])
		}
		return fail(err)
	}
	addressLength := 0
	switch response[3] {
	case 1:
		addressLength = 4
	case 4:
		addressLength = 16
	case 3:
		length := []byte{0}
		if _, err = io.ReadFull(connection, length); err != nil {
			return fail(err)
		}
		addressLength = int(length[0])
	default:
		return fail(errors.New("Tor SOCKS proxy returned an invalid address type"))
	}
	if _, err = io.ReadFull(connection, make([]byte, addressLength+2)); err != nil {
		return fail(err)
	}
	_ = connection.SetDeadline(time.Time{})
	return connection, nil
}

func (s *Service) handleP2PConnect(w http.ResponseWriter, request *http.Request) {
	if strings.Split(request.Header.Get("Content-Type"), ";")[0] != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	request.Body = http.MaxBytesReader(w, request.Body, 4096)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		Onion string `json:"onion"`
	}
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "request must contain one JSON object", http.StatusBadRequest)
		return
	}
	address, err := s.tunnels.connect(request.Context(), input.Onion)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errInvalidOnion) {
			status = http.StatusBadRequest
		}
		if errors.Is(err, errTunnelLimit) {
			status = http.StatusTooManyRequests
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		UDPAddress string `json:"udp_address"`
	}{address})
}
