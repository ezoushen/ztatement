// Command ztatement-supervisor runs the Rakazo-host side of ztatement under Docker Compose.
//
//	ztatement-supervisor space|card      run one origin until stopped
//	ztatement-supervisor stop space|card the stop cleanup alone
//	ztatement-supervisor health space|card
//	ztatement-supervisor launch [flags] -- command...
//
// It ports ops/standing_origin.py and ops/card_supervisor.py. Errors are reported without
// approval, database or key data, as the Python supervisors do.
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	h := production()
	switch {
	case len(args) == 1 && (args[0] == "space" || args[0] == "card"):
		syscall.Umask(0o077)
		return serve(ctx, h, args[0])
	case len(args) == 2 && args[0] == "stop":
		syscall.Umask(0o077)
		s, err := newSupervisor(h, args[1])
		if err != nil || s.stop(ctx) != nil {
			h.say("%s origin unavailable", args[1])
			return 1
		}
		return 0
	case len(args) == 2 && args[0] == "health":
		return health(h, args[1])
	case args[0] == "launch":
		if err := launch(args[1:]); err != nil {
			h.say("launch refused")
			return 1
		}
		return 0
	}
	return 2
}

// serve is the unit's restart loop: Restart=always with RestartSec=15s and RuntimeMaxSec=23h.
// Every start reads the configuration and checks the MANIFEST again, as a new unit start does.
// A canary refusal is different: the origin stays stopped until the api image changes.
func serve(ctx context.Context, h *Host, kind string) int {
	for {
		writeStatus(h, kind, "starting", "", "")
		s, err := newSupervisor(h, kind)
		if err == nil {
			err = s.cycle(ctx)
		}
		if ctx.Err() != nil {
			return 0
		}
		var refused errCanary
		switch {
		case errors.As(err, &refused):
			s.status("stopped", refused.image, "canary did not match")
			h.say("canary did not match %s; the origins stay stopped until the api image changes", refused.image)
			if s.waitForChange(ctx, refused.image) != nil {
				return 0
			}
			continue
		case errors.Is(err, errCanaryUnavailable):
			s.status("stopped", "", "canary unavailable")
			h.say("%s origin stopped: canary unavailable, trying again", kind)
		case errors.Is(err, errWaiting):
			s.status("stopped", "", "waiting for the Space canary")
			h.say("card origin waiting for the Space canary")
		case errors.Is(err, errLifetime):
			h.say("%s origin restarting after its 23 hours", kind)
		case errors.Is(err, errImageChanged):
			h.say("%s origin restarting on the new api image", kind)
		default:
			writeStatus(h, kind, "stopped", "", "unavailable")
			h.say("%s origin unavailable", kind)
		}
		if h.Sleep(ctx, 15*time.Second) != nil {
			return 0
		}
	}
}

// waitForChange polls the api image every 30 s until it differs from the refused one.
func (s *Supervisor) waitForChange(ctx context.Context, refused string) error {
	for {
		if err := s.h.Sleep(ctx, 30*time.Second); err != nil {
			return err
		}
		if image, err := s.h.followImage(ctx); err == nil && image != refused {
			return nil
		}
	}
}

// health exits 0 only while the origin reports ready.
func health(h *Host, kind string) int {
	if kind != "space" && kind != "card" {
		return 2
	}
	raw, err := os.ReadFile(filepath.Join(h.path(statusDir), kind+".json"))
	if err != nil {
		return 1
	}
	v, err := decode(raw)
	m, ok := v.(map[string]any)
	if err != nil || !ok || m["state"] != "ready" {
		return 1
	}
	return 0
}
