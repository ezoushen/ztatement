// ztatement's dedicated tailnet node. TLS remains end-to-end. No host network
// listeners, IP forwarding, proxy headers, system daemon or shared node keys.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

const (
	state    = "/var/lib/ztatement-edge"
	link     = "/run/ztatement-edge/approve"
	sockets  = "/run/ztatement-receiver"
	hostname = "ztatement-space"
)

var refused = errors.New("edge unavailable")
var network = netip.MustParsePrefix("100.64.0.0/10")

type identity struct {
	IP netip.Addr
	ID tailcfg.StableNodeID
}

type policy struct {
	Self, T3, Rakazo identity
}

func (p policy) valid() bool {
	seen := map[netip.Addr]bool{}
	ids := map[tailcfg.StableNodeID]bool{}
	for _, v := range []identity{p.Self, p.T3, p.Rakazo} {
		if !network.Contains(v.IP) || v.ID == "" || seen[v.IP] || ids[v.ID] {
			return false
		}
		seen[v.IP], ids[v.ID] = true, true
	}
	return true
}

func (p policy) route(peer identity, port uint16) string {
	switch {
	case peer == p.T3 && port == 8443:
		return "t3"
	case peer == p.Rakazo && port == 8443:
		return "rakazo"
	case peer == p.Rakazo && port == 8445:
		return "intake"
	}
	return ""
}

func (p policy) forward(ctx context.Context, lc *local.Client, c net.Conn, port uint16, dir string) {
	defer c.Close()
	addr, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil || (addr.Addr() != p.T3.IP && addr.Addr() != p.Rakazo.IP) {
		return
	}
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	who, err := lc.WhoIs(lookup, addr.String())
	if err != nil || who.Node == nil {
		return
	}
	name := p.route(identity{addr.Addr(), who.Node.StableID}, port)
	if name == "" {
		return
	}
	up, err := new(net.Dialer).DialContext(lookup, "unix", filepath.Join(dir, name+".sock"))
	if err != nil {
		return
	}
	defer up.Close()
	relay(ctx, c, up)
}

// Closing either direction must release its peer even when a TLS client
// disconnects without waiting for the other side to close.
func relay(ctx context.Context, c, up net.Conn) {
	deadline := time.Now().Add(60 * time.Second)
	c.SetDeadline(deadline)
	up.SetDeadline(deadline)
	done := make(chan struct{}, 2)
	copyStream := func(dst, src net.Conn) { io.Copy(dst, src); done <- struct{}{} }
	go copyStream(up, c)
	go copyStream(c, up)
	select {
	case <-ctx.Done():
	case <-done:
	}
}

func serve(ctx context.Context, s *tsnet.Server, p policy, dir string, ready chan struct{}) error {
	if !p.valid() {
		return refused
	}
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	st, err := lc.StatusWithoutPeers(ctx)
	ip, _ := s.TailscaleIPs()
	if err != nil || st.Self == nil || st.Self.ID != p.Self.ID || ip != p.Self.IP {
		return refused
	}
	stopped := make(chan error, 2)
	limit := make(chan struct{}, 32)
	for _, port := range []uint16{8443, 8445} {
		l, err := s.Listen("tcp4", netip.AddrPortFrom(ip, port).String())
		if err != nil {
			return err
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					stopped <- err
					return
				}
				select {
				case limit <- struct{}{}:
					go func() { defer func() { <-limit }(); p.forward(ctx, lc, c, port, dir) }()
				default:
					c.Close()
				}
			}
		}()
	}
	close(ready)
	select {
	case <-ctx.Done():
		return nil
	case err := <-stopped:
		return err
	}
}

func ownerLink(url string) bool {
	ok, _ := regexp.MatchString(`^https://login\.tailscale\.com/a/[a-zA-Z0-9_-]{8,128}$`, url)
	return ok
}

// Enrollment has no listeners. It terminates on registration, timeout or stop.
// Only a separately configured and started process may accept connections.
func enroll(ctx context.Context, s *tsnet.Server, tailnet tailcfg.StableTailnetID) error {
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	defer os.Remove(link)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var last string
	for {
		st, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return err
		}
		if st.BackendState == "Running" {
			if st.CurrentTailnet == nil || st.CurrentTailnet.StableID != tailnet || st.Self == nil || st.Self.HostName != hostname {
				return refused
			}
			ip, _ := s.TailscaleIPs()
			if !network.Contains(ip) || st.Self.ID == "" {
				return refused
			}
			// Public routing metadata only. Never read the daemon state file
			// to learn which node was registered.
			record, err := json.Marshal(identity{ip, st.Self.ID})
			if err != nil {
				return err
			}
			return os.WriteFile(state+"/identity.json", record, 0600)
		}
		if st.AuthURL != "" && st.AuthURL != last {
			if !ownerLink(st.AuthURL) {
				return refused
			}
			if err := os.WriteFile(link+".new", []byte(st.AuthURL), 0600); err != nil {
				return err
			}
			if err := os.Rename(link+".new", link); err != nil {
				return err
			}
			last = st.AuthURL
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func run() error {
	if len(os.Args) != 2 || os.Geteuid() != 0 {
		return refused
	}
	type config struct {
		Tailnet tailcfg.StableTailnetID
		Bind    *policy
	}
	var cfg config
	data, err := os.ReadFile("/etc/ztatement-edge/node.json")
	if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Tailnet == "" {
		return refused
	}
	start := os.Args[1]
	if start == "check" && cfg.Bind == nil {
		// Check the actual service sandbox before initiating any login.
		if _, err := x509.SystemCertPool(); err != nil {
			return refused
		}
		for _, dir := range []string{state, filepath.Dir(link)} {
			f, err := os.CreateTemp(dir, "probe-")
			if err != nil {
				return err
			}
			f.Close()
			if err := os.Remove(f.Name()); err != nil {
				return err
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", "controlplane.tailscale.com"); err != nil || len(ips) == 0 {
			return refused
		}
		return nil
	}
	if !(start == "enroll" && cfg.Bind == nil || start == "serve" && cfg.Bind != nil && cfg.Bind.valid()) {
		return refused
	}
	if start == "serve" {
		var registered identity
		data, err := os.ReadFile(state + "/identity.json")
		if err != nil || json.Unmarshal(data, &registered) != nil || registered != cfg.Bind.Self {
			return refused
		}
	}
	s := &tsnet.Server{Dir: state, Hostname: hostname, UserLogf: logger.Discard, Logf: logger.Discard}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	if err := s.Start(); err != nil {
		return err
	}
	defer s.Close()
	if start == "enroll" {
		return enroll(startup, s, cfg.Tailnet)
	}
	st, err := s.Up(startup)
	if err != nil || st.CurrentTailnet == nil || st.CurrentTailnet.StableID != cfg.Tailnet {
		return refused
	}
	return serve(ctx, s, *cfg.Bind, sockets, make(chan struct{}))
}

func main() {
	syscall.Umask(0077)
	// No environment-supplied auth, control URL or proxy.
	os.Clearenv()
	os.Setenv("TS_DEBUG_LOGTAIL_DISABLE", "1")
	if run() != nil {
		os.Exit(1)
	}
}
