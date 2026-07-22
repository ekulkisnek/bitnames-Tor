package sidecar

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestValidateLoopback(t *testing.T) {
	valid := []string{"127.0.0.1:1", "localhost:65535", "[::1]:19050"}
	for _, addr := range valid {
		if err := validateLoopback(addr); err != nil {
			t.Errorf("validateLoopback(%q): %v", addr, err)
		}
	}
	invalid := []string{"0.0.0.0:80", "192.0.2.1:80", "example.com:80", "127.0.0.1", "127.0.0.1:0"}
	for _, addr := range invalid {
		if err := validateLoopback(addr); err == nil {
			t.Errorf("validateLoopback(%q) unexpectedly succeeded", addr)
		}
	}
}

func TestP2PDefaults(t *testing.T) {
	cfg, err := DefaultConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.P2PListenAddr != "127.0.0.1:37997" || cfg.P2PTargetAddr != "127.0.0.1:4002" || cfg.P2POnionPort != 6002 {
		t.Fatalf("unexpected p2p defaults: %+v", cfg)
	}
}

func TestFindTor(t *testing.T) {
	dir := t.TempDir()
	tor := filepath.Join(dir, "tor")
	if err := os.WriteFile(tor, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := findTor(tor, "/irrelevant/bitnames-tor", nil)
	if err != nil || got != tor {
		t.Fatalf("findTor() = %q, %v", got, err)
	}
}

func TestFindTorAdjacentThenPath(t *testing.T) {
	dir := t.TempDir()
	name := "tor"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	adjacent := filepath.Join(dir, "tor", name)
	if err := os.MkdirAll(filepath.Dir(adjacent), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adjacent, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := findTor("", filepath.Join(dir, "bitnames-tor"), func(string) (string, error) {
		return "/path/tor", nil
	})
	if err != nil || got != adjacent {
		t.Fatalf("adjacent findTor() = %q, %v", got, err)
	}
	if err := os.Remove(adjacent); err != nil {
		t.Fatal(err)
	}
	got, err = findTor("", filepath.Join(dir, "bitnames-tor"), func(string) (string, error) {
		return "/path/tor", nil
	})
	if err != nil || got != "/path/tor" {
		t.Fatalf("PATH findTor() = %q, %v", got, err)
	}
}

func TestTorArgs(t *testing.T) {
	cfg := Config{
		ConfigDir: "/data", SocksAddr: defaultSocks, TargetAddr: defaultTarget,
		P2PListenAddr: defaultP2P, OnionPort: 80, P2POnionPort: 6002,
	}
	want := []string{
		"--DataDirectory", filepath.Join("/data", "tor-data"),
		"--SocksPort", "127.0.0.1:19050",
		"--HiddenServiceDir", filepath.Join("/data", "onion"),
		"--HiddenServiceVersion", "3",
		"--HiddenServicePort", "80 127.0.0.1:37999",
		"--HiddenServicePort", "6002 127.0.0.1:37997",
		"--Log", "notice stdout",
	}
	if got := torArgs(cfg); !reflect.DeepEqual(got, want) {
		t.Fatalf("torArgs() = %#v, want %#v", got, want)
	}
}
