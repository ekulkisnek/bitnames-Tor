package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStatusAPIContract(t *testing.T) {
	service := New(Config{TargetAddr: defaultTarget, SocksAddr: defaultSocks, P2POnionPort: 6002})
	defer service.tunnels.close()
	response := httptest.NewRecorder()
	service.handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/status", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /status returned %d", response.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"state", "ready", "onion", "p2p_ready", "p2p_onion", "socks_address", "target_address", "error"} {
		if _, ok := body[key]; !ok {
			t.Errorf("GET /status is missing %q", key)
		}
	}
	if len(body) != 8 {
		t.Errorf("GET /status returned unstable extra fields: %#v", body)
	}

	health := httptest.NewRecorder()
	service.handler().ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health while stopped returned %d", health.Code)
	}
	service.markHostname(fakeOnion)
	health = httptest.NewRecorder()
	service.handler().ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health before Tor bootstrap returned %d", health.Code)
	}
	service.markBootstrapped()
	if status := service.snapshot(); status.P2PReady || status.P2POnion != fakeOnion+":6002" {
		t.Fatalf("unexpected p2p status before listener starts: %+v", status)
	}
	health = httptest.NewRecorder()
	service.handler().ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("GET /health while ready returned %d", health.Code)
	}
}

func TestControlAPIRequiresToken(t *testing.T) {
	service := New(Config{TargetAddr: defaultTarget, SocksAddr: defaultSocks, P2POnionPort: 6002})
	defer service.tunnels.close()
	service.controlToken = "secret"
	unauthorized := httptest.NewRecorder()
	service.handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/status", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/status", nil)
	request.Header.Set("Authorization", "Bearer secret")
	authorized := httptest.NewRecorder()
	service.handler().ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authorized status = %d", authorized.Code)
	}
	path := filepath.Join(t.TempDir(), "control-token")
	first, err := loadOrCreateControlToken(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateControlToken(path)
	if err != nil || first != second {
		t.Fatalf("token was not stable: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("token permissions: %v, %v", info, err)
	}
}

func TestServicePublishesOnionStatusAndStops(t *testing.T) {
	statusAddr := freeAddr(t)
	cfg := Config{
		TorPath:       os.Args[0],
		TargetAddr:    "127.0.0.1:37999",
		StatusAddr:    statusAddr,
		SocksAddr:     freeAddr(t),
		P2PListenAddr: freeAddr(t),
		P2PTargetAddr: defaultQUIC,
		ConfigDir:     t.TempDir(),
		OnionPort:     80,
		P2POnionPort:  6002,
	}
	service := New(cfg)
	service.stdout, service.stderr = io.Discard, io.Discard
	service.command = func(name string, args ...string) *exec.Cmd {
		cmdArgs := append([]string{"-test.run=TestTorHelperProcess", "--"}, args...)
		cmd := exec.Command(name, cmdArgs...)
		cmd.Env = append(os.Environ(), "BITNAMES_TOR_HELPER=1")
		return cmd
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()

	var status Status
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		token, _ := os.ReadFile(filepath.Join(cfg.ConfigDir, "control-token"))
		request, _ := http.NewRequest(http.MethodGet, "http://"+statusAddr+"/health", nil)
		request.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(token)))
		response, err := http.DefaultClient.Do(request)
		if err == nil {
			_ = json.NewDecoder(response.Body).Decode(&status)
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !status.Ready || status.Onion != fakeOnion {
		t.Fatalf("service never became ready: %+v", status)
	}
	if status.State != "ready" || status.TargetAddress != cfg.TargetAddr || status.SocksAddress != cfg.SocksAddr {
		t.Fatalf("unexpected status: %+v", status)
	}
	if !status.P2PReady || status.P2POnion != fakeOnion+":6002" {
		t.Fatalf("unexpected p2p status: %+v", status)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() during graceful stop: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("service did not stop")
	}
}

const fakeOnion = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"

func TestTorHelperProcess(t *testing.T) {
	if os.Getenv("BITNAMES_TOR_HELPER") != "1" {
		return
	}
	var hiddenDir string
	for i, arg := range os.Args {
		if arg == "--HiddenServiceDir" && i+1 < len(os.Args) {
			hiddenDir = os.Args[i+1]
		}
	}
	if hiddenDir == "" {
		fmt.Fprintln(os.Stderr, "missing HiddenServiceDir")
		os.Exit(2)
	}
	if err := os.MkdirAll(hiddenDir, 0o700); err != nil {
		os.Exit(2)
	}
	if err := os.WriteFile(filepath.Join(hiddenDir, "hostname"), []byte(fakeOnion+"\n"), 0o600); err != nil {
		os.Exit(2)
	}
	fmt.Println("Bootstrapped 100% (done): Done")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	os.Exit(0)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	return addr
}
