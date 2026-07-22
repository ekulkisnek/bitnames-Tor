package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestP2PTunnelThroughSOCKSAndUDPEcho(t *testing.T) {
	udpEcho := startUDPEcho(t)
	inbound := startInboundTunnel(t, udpEcho)
	socks, requested, accepts := startFakeSOCKS(t, inbound)
	manager := newTunnelManager(socks, 6002, 2*time.Second)
	defer manager.close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	udpAddress, err := manager.connect(ctx, fakeOnion+":6002")
	if err != nil {
		t.Fatal(err)
	}
	if target := <-requested; target != fakeOnion+":6002" {
		t.Fatalf("SOCKS target = %q", target)
	}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	remote, _ := net.ResolveUDPAddr("udp", udpAddress)
	message := []byte("QUIC datagram over Tor")
	if _, err := client.WriteToUDP(message, remote); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := client.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer[:n], message) {
		t.Fatalf("echo = %q, want %q", buffer[:n], message)
	}

	again, err := manager.connect(ctx, fakeOnion+":6002")
	if err != nil || again != udpAddress {
		t.Fatalf("second connect = %q, %v; want %q", again, err, udpAddress)
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("SOCKS accepted %d streams; want one tunnel per onion", got)
	}
}

func TestP2PConnectAPIAndValidation(t *testing.T) {
	udpEcho := startUDPEcho(t)
	inbound := startInboundTunnel(t, udpEcho)
	socks, _, _ := startFakeSOCKS(t, inbound)
	service := New(Config{SocksAddr: socks, P2POnionPort: 6002})
	defer service.tunnels.close()

	for _, onion := range []string{
		"example.com:6002",
		fakeOnion + ":80",
		strings.ToUpper(fakeOnion) + ":6002",
		"short.onion:6002",
	} {
		request := httptest.NewRequest(http.MethodPost, "/p2p/connect", strings.NewReader(`{"onion":"`+onion+`"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		service.handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("POST target %q returned %d", onion, response.Code)
		}
	}

	request := httptest.NewRequest(http.MethodPost, "/p2p/connect", strings.NewReader(`{"onion":"`+fakeOnion+`:6002"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	service.handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("POST /p2p/connect returned %d: %s", response.Code, response.Body.String())
	}
	var body map[string]string
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if err := validateLoopback(body["udp_address"]); err != nil {
		t.Fatalf("API returned non-loopback UDP address %q: %v", body["udp_address"], err)
	}
}

func TestTunnelLimitAndFailedHandshakeCleanup(t *testing.T) {
	manager := newTunnelManager(defaultSocks, 6002, time.Minute)
	defer manager.close()
	manager.maximum = 1
	left, right := net.Pipe()
	manager.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		return left, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := manager.connect(ctx, fakeOnion+":6002"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.connect(ctx, strings.Repeat("b", 56)+".onion:6002"); !errors.Is(err, errTunnelLimit) {
		t.Fatalf("second onion error = %v, want tunnel limit", err)
	}
	right.Close()

	failed := newTunnelManager(defaultSocks, 6002, time.Minute)
	defer failed.close()
	failed.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("SOCKS unavailable")
	}
	if _, err := failed.connect(ctx, fakeOnion+":6002"); err == nil {
		t.Fatal("failed SOCKS handshake unexpectedly succeeded")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		failed.mu.Lock()
		count := len(failed.tunnels)
		failed.mu.Unlock()
		if count == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("failed initial tunnel was not cleaned up")
}

func TestOutboundTunnelReconnects(t *testing.T) {
	manager := newTunnelManager(defaultSocks, 6002, time.Second)
	defer manager.close()
	manager.retry = 10 * time.Millisecond
	var attempts atomic.Int32
	manager.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		local, remote := net.Pipe()
		if attempts.Add(1) == 1 {
			remote.Close()
		} else {
			go func() {
				defer remote.Close()
				for {
					payload, err := readFrame(remote)
					if err != nil || writeFrame(remote, payload) != nil {
						return
					}
				}
			}()
		}
		return local, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	address, err := manager.connect(ctx, fakeOnion+":6002")
	if err != nil {
		t.Fatal(err)
	}
	remote, _ := net.ResolveUDPAddr("udp", address)
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	message := []byte("after reconnect")
	buffer := make([]byte, 64)
	for ctx.Err() == nil {
		_, _ = client.WriteToUDP(message, remote)
		_ = client.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		n, _, err := client.ReadFromUDP(buffer)
		if err == nil && bytes.Equal(buffer[:n], message) {
			if attempts.Load() < 2 {
				t.Fatal("datagram succeeded without reconnecting")
			}
			return
		}
	}
	t.Fatal("tunnel did not recover after its Tor stream closed")
}

func TestIdleTunnelIsRemoved(t *testing.T) {
	manager := newTunnelManager(defaultSocks, 6002, 30*time.Millisecond)
	defer manager.close()
	local, remote := net.Pipe()
	defer remote.Close()
	manager.dial = func(context.Context, string, string, time.Duration) (net.Conn, error) {
		return local, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := manager.connect(ctx, fakeOnion+":6002"); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		manager.mu.Lock()
		count := len(manager.tunnels)
		manager.mu.Unlock()
		if count == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("idle tunnel was not removed")
}

func TestFrameLimitAndInboundIdleTimeout(t *testing.T) {
	if err := writeFrame(io.Discard, make([]byte, maxDatagramSize+1)); err == nil {
		t.Fatal("oversized datagram was accepted")
	}
	oversized := []byte{0xff, 0xff}
	if _, err := readFrame(bytes.NewReader(oversized)); err == nil {
		t.Fatal("oversized framed datagram was accepted")
	}

	local, remote := net.Pipe()
	defer remote.Close()
	udpTarget := startUDPEcho(t)
	done := make(chan error, 1)
	go func() {
		done <- bridgeTCPToUDP(context.Background(), local, udpTarget, 20*time.Millisecond)
	}()
	select {
	case err := <-done:
		if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			t.Fatalf("idle bridge error = %v, want timeout", err)
		}
	case <-time.After(time.Second):
		t.Fatal("idle bridge did not time out")
	}
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	connection, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	go func() {
		buffer := make([]byte, maxDatagramSize)
		for {
			n, peer, err := connection.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = connection.WriteToUDP(buffer[:n], peer)
		}
	}()
	return connection.LocalAddr().String()
}

func startInboundTunnel(t *testing.T, udpTarget string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _ = bridgeTCPToUDP(ctx, connection, udpTarget, 2*time.Second) }()
		}
	}()
	return listener.Addr().String()
}

func startFakeSOCKS(t *testing.T, forward string) (string, <-chan string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requested := make(chan string, 8)
	accepts := &atomic.Int32{}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go fakeSOCKSConnection(connection, forward, requested)
		}
	}()
	return listener.Addr().String(), requested, accepts
}

func fakeSOCKSConnection(connection net.Conn, forward string, requested chan<- string) {
	defer connection.Close()
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(connection, greeting); err != nil || !bytes.Equal(greeting, []byte{5, 1, 0}) {
		return
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return
	}
	header := make([]byte, 5)
	if _, err := io.ReadFull(connection, header); err != nil || !bytes.Equal(header[:4], []byte{5, 1, 0, 3}) {
		return
	}
	tail := make([]byte, int(header[4])+2)
	if _, err := io.ReadFull(connection, tail); err != nil {
		return
	}
	port := int(tail[len(tail)-2])<<8 | int(tail[len(tail)-1])
	requested <- string(tail[:len(tail)-2]) + ":" + strconv.Itoa(port)
	remote, err := net.Dial("tcp", forward)
	if err != nil {
		return
	}
	defer remote.Close()
	if _, err := connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(connection, remote); done <- struct{}{} }()
	go func() { _, _ = io.Copy(remote, connection); done <- struct{}{} }()
	<-done
}
