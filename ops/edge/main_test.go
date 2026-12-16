package main

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestOwnerLink(t *testing.T) {
	for _, u := range []string{"http://login.tailscale.com/a/123", "https://login.tailscale.com.evil.invalid/a/token", "https://login.tailscale.com@x.invalid/a/token", "https://login.tailscale.com/a/code?next=foo", "https://login.tailscale.com/a/../x", "https://login.tailscale.com/a/"} {
		if ownerLink(u) {
			t.Fatal("non-owner link accepted")
		}
	}
	if !ownerLink("https://login.tailscale.com/a/abcdef0123456789") {
		t.Fatal("link denied")
	}
}

// Four real WireGuard endpoints with a local control server and relay. No
// enrolled devices, login tokens or production listeners are used here.
func TestMesh(t *testing.T) {
	t.Setenv("TS_DEBUG_LOGTAIL_DISABLE", "1")
	t.Setenv("TS_AUTHKEY", "")
	t.Setenv("TS_CLIENT_SECRET", "")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	d := derpserver.New(key.NewNode(), logger.Discard)
	relay := httptest.NewTLSServer(derpserver.Handler(d))
	t.Cleanup(func() { d.Close(); relay.Close() })
	n := &tailcfg.DERPNode{Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", DERPPort: relay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true}
	derp := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{n}}}}
	control := &testcontrol.Server{
		DERPMap:        derp,
		MagicDNSDomain: "example.ts.net", Logf: logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	node := func(name string) (*tsnet.Server, identity) {
		s := &tsnet.Server{Dir: t.TempDir(), Store: new(mem.Store), Hostname: name,
			ControlURL: control.HTTPTestServer.URL, Ephemeral: true, UserLogf: logger.Discard, Logf: logger.Discard}
		t.Cleanup(func() { s.Close() })
		st, err := s.Up(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ip, _ := s.TailscaleIPs()
		return s, identity{ip, st.Self.ID}
	}
	srv, self := node("edge")
	project, t3 := node("t3")
	source, rakazo := node("rakazo")
	third, _ := node("other")
	peers := policy{Self: self, T3: t3, Rakazo: rakazo}
	if !peers.valid() {
		t.Fatalf("invalid fixture addresses %v %v %v, ID lengths %d %d %d", self.IP, t3.IP, rakazo.IP, len(self.ID), len(t3.ID), len(rakazo.ID))
	}
	bad := peers
	bad.T3.ID = bad.Rakazo.ID
	if bad.valid() {
		t.Fatal("same node may not act as both roles")
	}
	bad = peers
	bad.T3.IP = netip.MustParseAddr("127.0.0.1")
	if bad.valid() {
		t.Fatal("non-tailnet IP accepted")
	}
	if peers.route(identity{t3.IP, rakazo.ID}, 8443) != "" || peers.route(identity{t3.IP, "changed"}, 8443) != "" || peers.route(t3, 443) != "" {
		t.Fatal("identity/port mismatch")
	}
	dir := os.Getenv("ZTATEMENT_TEST_SOCKETS")
	realReceiver := dir != ""
	var names []string
	if !realReceiver {
		dir = t.TempDir()
		names = []string{"t3", "rakazo", "intake"}
	}
	for _, name := range names {
		l, err := net.Listen("unix", filepath.Join(dir, name+".sock"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 4)
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(c, b); err == nil && string(b) == "ping" {
					io.WriteString(c, name)
				}
				c.Close()
			}
		}()
	}
	ready := make(chan struct{})
	ended := make(chan error, 1)
	go func() { ended <- serve(ctx, srv, peers, dir, ready) }()
	select {
	case <-ready:
	case err := <-ended:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if realReceiver {
		labClients(t, ctx, project, source, peers)
		return
	}
	for _, test := range []struct {
		client *tsnet.Server
		port   uint16
		want   string
	}{
		{project, 8443, "t3"}, {source, 8443, "rakazo"}, {source, 8445, "intake"},
		{project, 8445, ""}, {third, 8443, ""}, {third, 8445, ""},
	} {
		c, err := test.client.Dial(ctx, "tcp", netip.AddrPortFrom(self.IP, test.port).String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "ping")
		got, err := io.ReadAll(c)
		c.Close()
		if string(got) != test.want || test.want != "" && err != nil {
			t.Fatalf("expected %q got %q, %v", test.want, got, err)
		}
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("timeout does not prove refusal")
		}
	}
	cancel()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
}
