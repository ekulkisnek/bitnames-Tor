package sidecar

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	defaultTarget = "127.0.0.1:37999"
	defaultStatus = "127.0.0.1:37998"
	defaultSocks  = "127.0.0.1:19050"
)

type Config struct {
	TorPath    string
	TargetAddr string
	StatusAddr string
	SocksAddr  string
	ConfigDir  string
	OnionPort  int
}

func DefaultConfig() (Config, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return Config{}, fmt.Errorf("find OS config directory: %w", err)
	}
	return Config{
		TargetAddr: defaultTarget,
		StatusAddr: defaultStatus,
		SocksAddr:  defaultSocks,
		ConfigDir:  filepath.Join(base, "bitnames-tor"),
		OnionPort:  80,
	}, nil
}

func (c Config) Validate() error {
	for name, addr := range map[string]string{
		"target": c.TargetAddr,
		"status": c.StatusAddr,
		"socks":  c.SocksAddr,
	} {
		if err := validateLoopback(addr); err != nil {
			return fmt.Errorf("%s address: %w", name, err)
		}
	}
	if c.ConfigDir == "" {
		return errors.New("config directory is required")
	}
	if c.OnionPort < 1 || c.OnionPort > 65535 {
		return errors.New("onion port must be between 1 and 65535")
	}
	return nil
}

func validateLoopback(addr string) error {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("host must be a numeric loopback address or localhost")
	}
	return nil
}

func findTor(explicit, executable string, lookPath func(string) (string, error)) (string, error) {
	if explicit != "" {
		if info, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("find Tor executable %q: %w", explicit, err)
		} else if info.IsDir() {
			return "", fmt.Errorf("Tor executable %q is a directory", explicit)
		}
		return explicit, nil
	}
	name := "tor"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	adjacent := filepath.Join(filepath.Dir(executable), "tor", name)
	if info, err := os.Stat(adjacent); err == nil && !info.IsDir() {
		return adjacent, nil
	}
	path, err := lookPath("tor")
	if err != nil {
		return "", fmt.Errorf("Tor was not found at %s or on PATH; install the bitnames-Tor bundle or use -tor", adjacent)
	}
	return path, nil
}

func torArgs(c Config) []string {
	return []string{
		"--DataDirectory", filepath.Join(c.ConfigDir, "tor-data"),
		"--SocksPort", c.SocksAddr,
		"--HiddenServiceDir", filepath.Join(c.ConfigDir, "onion"),
		"--HiddenServiceVersion", "3",
		"--HiddenServicePort", fmt.Sprintf("%d %s", c.OnionPort, c.TargetAddr),
		"--Log", "notice stdout",
	}
}
