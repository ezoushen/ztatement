// Test-only transport for the Linux network-namespace rehearsal. The native
// Python clients dial fixture addresses inside a disconnected namespace.
package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"tailscale.com/tsnet"
	"testing"
)

func labClients(t *testing.T, ctx context.Context, project, source *tsnet.Server, p policy) {
	me, err := os.Readlink("/proc/self/ns/net")
	host, err2 := os.Readlink("/proc/1/ns/net")
	nics, err3 := net.Interfaces()
	if err != nil || err2 != nil || err3 != nil || me == host || len(nics) != 1 || nics[0].Name != "lo" || os.Geteuid() != 0 {
		t.Fatal("disconnected Linux namespace required")
	}
	for _, r := range []struct {
		host   string
		port   uint16
		client *tsnet.Server
	}{
		{"100.64.17.2", 8443, source}, {"100.64.17.2", 8445, source}, {"100.64.17.3", 8443, project},
	} {
		addr := netip.AddrPortFrom(netip.MustParseAddr(r.host), r.port)
		l, err := net.Listen("tcp4", addr.String())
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
				go func() {
					defer c.Close()
					up, err := r.client.Dial(ctx, "tcp", netip.AddrPortFrom(p.Self.IP, r.port).String())
					if err != nil {
						return
					}
					defer up.Close()
					relay(ctx, c, up)
				}()
			}
		}()
	}
	if err := json.NewEncoder(os.Stdout).Encode(p); err != nil {
		t.Fatal(err)
	}
	var done [1]byte
	if _, err := io.ReadFull(os.Stdin, done[:]); err != nil || done[0] != 1 {
		t.Fatal("rehearsal did not finish")
	}
}
