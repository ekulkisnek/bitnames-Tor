package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/LayerTwo-Labs/bitnames-tor/internal/sidecar"
)

var version = "dev"

func main() {
	cfg, err := sidecar.DefaultConfig()
	if err != nil {
		log.Fatal(err)
	}
	flag.StringVar(&cfg.TorPath, "tor", "", "Tor executable (default: bundled tor/tor, then PATH)")
	flag.StringVar(&cfg.TargetAddr, "target", cfg.TargetAddr, "loopback BitWindow BitMessage address")
	flag.StringVar(&cfg.StatusAddr, "status", cfg.StatusAddr, "loopback status API address")
	flag.StringVar(&cfg.SocksAddr, "socks", cfg.SocksAddr, "loopback SOCKS proxy address")
	flag.StringVar(&cfg.P2PListenAddr, "p2p-listen", cfg.P2PListenAddr, "loopback Tor-to-UDP tunnel address")
	flag.StringVar(&cfg.P2PTargetAddr, "p2p-target", cfg.P2PTargetAddr, "loopback BitNames QUIC UDP address")
	flag.StringVar(&cfg.ConfigDir, "config-dir", cfg.ConfigDir, "persistent Tor data directory")
	flag.IntVar(&cfg.OnionPort, "onion-port", cfg.OnionPort, "public onion service port")
	flag.IntVar(&cfg.P2POnionPort, "p2p-onion-port", cfg.P2POnionPort, "public BitNames tunnel onion port")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := cfg.Validate(); err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("bitnames-tor %s starting; status http://%s/status", version, cfg.StatusAddr)
	if err := sidecar.New(cfg).Run(ctx); err != nil {
		log.Fatal(err)
	}
}
