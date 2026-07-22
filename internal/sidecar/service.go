package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var onionPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

type Status struct {
	State         string `json:"state"`
	Ready         bool   `json:"ready"`
	Onion         string `json:"onion"`
	P2PReady      bool   `json:"p2p_ready"`
	P2POnion      string `json:"p2p_onion"`
	SocksAddress  string `json:"socks_address"`
	TargetAddress string `json:"target_address"`
	Error         string `json:"error"`
}

type Service struct {
	cfg          Config
	mu           sync.RWMutex
	status       Status
	bootstrapped bool
	p2pListening bool
	tunnelIdle   time.Duration
	tunnels      *tunnelManager
	command      func(string, ...string) *exec.Cmd
	stdout       io.Writer
	stderr       io.Writer
	controlToken string
}

func New(cfg Config) *Service {
	service := &Service{
		cfg: cfg,
		status: Status{
			State:         "stopped",
			SocksAddress:  cfg.SocksAddr,
			TargetAddress: cfg.TargetAddr,
		},
		command:    exec.Command,
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		tunnelIdle: 10 * time.Minute,
	}
	service.tunnels = newTunnelManager(cfg.SocksAddr, cfg.P2POnionPort, service.tunnelIdle)
	return service
}

func (s *Service) Run(ctx context.Context) error {
	defer s.tunnels.close()
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	if err := privateDir(s.cfg.ConfigDir); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	token, err := loadOrCreateControlToken(filepath.Join(s.cfg.ConfigDir, "control-token"))
	if err != nil {
		return fmt.Errorf("initialize control authentication: %w", err)
	}
	s.controlToken = token
	torDataDir := filepath.Join(s.cfg.ConfigDir, "tor-data")
	onionDir := filepath.Join(s.cfg.ConfigDir, "onion")
	if err := privateDir(torDataDir); err != nil {
		return fmt.Errorf("create Tor data directory: %w", err)
	}
	if err := privateDir(onionDir); err != nil {
		return fmt.Errorf("create onion key directory: %w", err)
	}
	listener, err := net.Listen("tcp", s.cfg.StatusAddr)
	if err != nil {
		return fmt.Errorf("listen for status API: %w", err)
	}
	p2pListener, err := net.Listen("tcp", s.cfg.P2PListenAddr)
	if err != nil {
		listener.Close()
		return fmt.Errorf("listen for p2p tunnel: %w", err)
	}
	s.mu.Lock()
	s.p2pListening = true
	s.mu.Unlock()

	executable, err := os.Executable()
	if err != nil {
		listener.Close()
		p2pListener.Close()
		return fmt.Errorf("find bitnames-tor executable: %w", err)
	}
	tor, err := findTor(s.cfg.TorPath, executable, exec.LookPath)
	if err != nil {
		listener.Close()
		p2pListener.Close()
		return err
	}
	cmd := s.command(tor, torArgs(s.cfg)...)
	cmd.Stdout = &bootstrapLog{destination: s.stdout, ready: s.markBootstrapped}
	cmd.Stderr = s.stderr
	s.mu.Lock()
	s.status.State, s.status.Ready, s.status.P2PReady, s.status.Error = "bootstrapping", false, false, ""
	s.bootstrapped = false
	s.mu.Unlock()
	if err := cmd.Start(); err != nil {
		listener.Close()
		p2pListener.Close()
		return fmt.Errorf("start Tor: %w", err)
	}

	server := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 3 * time.Second}
	tunnelCtx, stopTunnels := context.WithCancel(context.Background())
	p2pDone := make(chan error, 1)
	go func() { p2pDone <- s.serveP2P(tunnelCtx, p2pListener) }()
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	pollCtx, stopPoll := context.WithCancel(context.Background())
	go s.pollHostname(pollCtx)

	var runErr error
	select {
	case <-ctx.Done():
		runErr = stopProcess(cmd, waitDone)
	case err := <-waitDone:
		if err != nil {
			runErr = fmt.Errorf("Tor exited: %w", err)
		} else {
			runErr = errors.New("Tor exited unexpectedly")
		}
	case err := <-serveDone:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("status API stopped: %w", err)
		}
		_ = stopProcess(cmd, waitDone)
	case err := <-p2pDone:
		runErr = errors.New("p2p tunnel stopped unexpectedly")
		if err != nil {
			runErr = fmt.Errorf("p2p tunnel stopped: %w", err)
		}
		_ = stopProcess(cmd, waitDone)
	}
	stopPoll()
	stopTunnels()
	_ = p2pListener.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
	s.setStatus(func(st *Status) {
		st.State, st.Ready, st.P2PReady = "stopped", false, false
		if runErr != nil {
			st.State = "error"
			st.Error = runErr.Error()
		}
	})
	s.mu.Lock()
	s.bootstrapped, s.p2pListening = false, false
	s.mu.Unlock()
	return runErr
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func loadOrCreateControlToken(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		token := strings.TrimSpace(string(raw))
		if decoded, decodeErr := hex.DecodeString(token); decodeErr == nil && len(decoded) == 32 {
			if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
				return "", chmodErr
			}
			return token, nil
		}
		return "", errors.New("control token file is invalid")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return loadOrCreateControlToken(path)
	}
	if err != nil {
		return "", err
	}
	if _, err = file.WriteString(token + "\n"); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	return token, nil
}

func stopProcess(cmd *exec.Cmd, waitDone <-chan error) error {
	if cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Signal(os.Interrupt)
	select {
	case <-waitDone:
		return nil
	case <-time.After(5 * time.Second):
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("stop Tor: %w", err)
		}
		<-waitDone
		return nil
	}
}

func (s *Service) pollHostname(ctx context.Context) {
	path := filepath.Join(s.cfg.ConfigDir, "onion", "hostname")
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			hostname := strings.TrimSpace(string(data))
			if onionPattern.MatchString(hostname) {
				s.markHostname(hostname)
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) markBootstrapped() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bootstrapped = true
	if s.status.Onion != "" {
		s.status.State, s.status.Ready, s.status.Error = "ready", true, ""
		s.status.P2PReady = s.p2pListening
	}
}

func (s *Service) markHostname(hostname string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status.Onion = hostname
	s.status.P2POnion = fmt.Sprintf("%s:%d", hostname, s.cfg.P2POnionPort)
	if s.bootstrapped {
		s.status.State, s.status.Ready, s.status.Error = "ready", true, ""
		s.status.P2PReady = s.p2pListening
	}
}

type bootstrapLog struct {
	mu          sync.Mutex
	destination io.Writer
	tail        string
	seen        bool
	ready       func()
}

func (w *bootstrapLog) Write(data []byte) (int, error) {
	n, err := w.destination.Write(data)
	w.mu.Lock()
	w.tail += string(data[:n])
	if len(w.tail) > 512 {
		w.tail = w.tail[len(w.tail)-512:]
	}
	becameReady := !w.seen && strings.Contains(w.tail, "Bootstrapped 100%")
	w.seen = w.seen || becameReady
	w.mu.Unlock()
	if becameReady {
		w.ready()
	}
	return n, err
}

func (s *Service) handler() http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, statusCode int) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(statusCode)
		_ = json.NewEncoder(w).Encode(s.snapshot())
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { write(w, http.StatusOK) })
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		if !s.snapshot().Ready {
			write(w, http.StatusServiceUnavailable)
			return
		}
		write(w, http.StatusOK)
	})
	mux.HandleFunc("POST /p2p/connect", s.handleP2PConnect)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.controlToken != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(s.controlToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Service) snapshot() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

func (s *Service) setStatus(update func(*Status)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	update(&s.status)
}
