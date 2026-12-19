package main

// Image follow and the canary: the origin runs in the image of the running, healthy api
// container, never pulls, and stays stopped when the canary does not match.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (f *fixture) supervisor(t *testing.T, kind string) (*Supervisor, *syncBuffer) {
	t.Helper()
	var out syncBuffer
	s, err := newSupervisor(f.host(&out), kind)
	if err != nil {
		t.Fatal(err)
	}
	return s, &out
}

func (f *fixture) statusOf(kind string) map[string]any {
	raw, err := os.ReadFile(f.path(filepath.Join(statusDir, kind+".json")))
	if err != nil {
		return nil
	}
	v, _ := decode(raw)
	m, _ := v.(map[string]any)
	return m
}

func (f *fixture) waitStatus(t *testing.T, kind string, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if m := f.statusOf(kind); m != nil && ok(m) {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("status never matched; last %v", f.statusOf(kind))
	return nil
}

func (f *fixture) noPull(t *testing.T) {
	t.Helper()
	for _, c := range f.calls() {
		if c.Argv[0] == "pull" || c.Argv[0] == "run" && c.Argv[3] != "--pull=never" {
			t.Fatalf("pulls: %v", c.Argv)
		}
	}
}

func lastArg(c call) []string { return c.Argv[len(c.Argv)-2:] }

func TestFollowRunsTheRunningHealthyImage(t *testing.T) {
	f := newFixture(t, "space", true)
	f.answer(func(a *answers) { a.APIImage = newImage })
	s, _ := f.supervisor(t, "space")
	if err := s.cycle(context.Background()); err == nil || err.Error() != "origin stopped" {
		t.Fatalf("cycle: %v", err)
	}
	canary, provider := f.runs(canaryName), f.runs(spaceOrigin.Name)
	if len(canary) != 1 || len(provider) != 1 {
		t.Fatalf("runs: canary %d provider %d", len(canary), len(provider))
	}
	if got := lastArg(canary[0]); got[0] != newImage || got[1] != canaryEntry {
		t.Fatalf("canary runs %v", got)
	}
	if got := lastArg(provider[0]); got[0] != newImage || got[1] != spaceOrigin.Entry {
		t.Fatalf("provider runs %v", got)
	}
	// The canary sees the approval directory read-only and no feed; its input carries the pin.
	if mount(canary[0].Argv, spaceOrigin.Feed) != "" || mount(canary[0].Argv, spaceOrigin.Auth) == "" {
		t.Fatalf("canary mounts %v", canary[0].Argv)
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(canary[0].Stdin), &input); err != nil {
		t.Fatal(err)
	}
	pin, _ := input["pin"].(map[string]any)
	if pin["messageId"] != "message-1" || input["key"] != readerKey || !strings.HasPrefix(input["reader"].(string), "postgres://ztatement_reader:") {
		t.Fatalf("canary input %v", input)
	}
	// The canary ran before the provider, under the same login.
	calls := f.calls()
	ci, pi := -1, -1
	for i, c := range calls {
		if c.Argv[0] == "run" && flagValue(c.Argv, "--name") == canaryName {
			ci = i
		}
		if c.Argv[0] == "run" && flagValue(c.Argv, "--name") == spaceOrigin.Name {
			pi = i
		}
	}
	if !(0 <= ci && ci < pi) {
		t.Fatalf("canary %d, provider %d", ci, pi)
	}
	marker, _, err := s.h.load(verified)
	if err != nil || marker["image"] != newImage {
		t.Fatalf("verified marker %v %v", marker, err)
	}
	f.noPull(t)
}

func TestFollowRefusesWithoutOneHealthyAPI(t *testing.T) {
	for name, change := range map[string]func(*answers){
		"starting":  func(a *answers) { a.APIHealth = "starting" },
		"unhealthy": func(a *answers) { a.APIHealth = "unhealthy" },
		"two":       func(a *answers) { a.API = []string{"api1", "api2"} },
		"none":      func(a *answers) { a.API = nil },
		"tag":       func(a *answers) { a.APIImage = "rakazo-api:latest" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "space", true)
			f.answer(change)
			s, _ := f.supervisor(t, "space")
			if err := s.cycle(context.Background()); err == nil {
				t.Fatal("started")
			}
			for _, c := range f.calls() {
				if c.Argv[0] == "run" || strings.HasPrefix(c.Stdin, "BEGIN;\n") {
					t.Fatalf("went on to %v", c.Argv)
				}
			}
		})
	}
}

func TestCanaryMismatchKeepsTheOriginStopped(t *testing.T) {
	for name, change := range map[string]func(*answers){
		"mismatch":  func(a *answers) { a.Canary, a.CanaryExit = "Rakazo canary unavailable\n", 1 },
		"exit":      func(a *answers) { a.Canary, a.CanaryExit = "match\n", 1 },
		"no answer": func(a *answers) { a.Canary = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "space", true)
			// An earlier pass on this image must not survive a failed canary.
			write(t, f.path(verified), []byte(`{"image": "`+apiImage+`"}`), 0o600)
			f.answer(change)
			var out syncBuffer
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan int)
			go func() { done <- serve(ctx, f.host(&out), "space") }()
			st := f.waitStatus(t, "space", func(m map[string]any) bool { return m["reason"] == "canary did not match" })
			if st["state"] != "stopped" || st["image"] != apiImage {
				t.Fatalf("status %v", st)
			}
			if len(f.runs(spaceOrigin.Name)) != 0 {
				t.Fatal("the provider ran")
			}
			if _, err := os.Lstat(f.path(verified)); !os.IsNotExist(err) {
				t.Fatal("verified marker kept")
			}
			// Stopped means cleaned up: no login, no run directories, no hand-over.
			if _, err := os.Stat(filepath.Join(f.state, "role")); !os.IsNotExist(err) {
				t.Fatal("reader login left behind")
			}
			for _, p := range []string{spaceOrigin.Auth, spaceOrigin.Feed} {
				if _, err := os.Lstat(f.path(p)); !os.IsNotExist(err) {
					t.Fatalf("%s left behind", p)
				}
			}
			// The same image is not tried again while the supervisor keeps looking; a new one is.
			polls := func() int {
				n := 0
				for _, c := range f.calls() {
					if c.Argv[0] == "inspect" && c.Argv[2] == "{{.State.Health.Status}}" {
						n++
					}
				}
				return n
			}
			for start := polls(); polls() < start+5; {
				time.Sleep(20 * time.Millisecond)
			}
			if n := len(f.runs(canaryName)); n != 1 {
				t.Fatalf("canary ran %d times on the refused image", n)
			}
			f.answer(func(a *answers) { a.APIImage, a.Canary, a.CanaryExit = newImage, "match\n", 0 })
			f.waitStatus(t, "space", func(m map[string]any) bool { return m["state"] == "ready" && m["image"] == newImage })
			cancel()
			if code := <-done; code != 0 {
				t.Fatalf("serve exit %d", code)
			}
			if !strings.Contains(out.String(), "canary did not match "+apiImage) {
				t.Fatalf("no reason reported: %q", out.String())
			}
		})
	}
}

func TestCardWaitsForTheSpaceCanary(t *testing.T) {
	f := newFixture(t, "card", true)
	s, _ := f.supervisor(t, "card")
	for _, marker := range []string{"", `{"image": "` + newImage + `"}`} {
		if marker != "" {
			write(t, f.path(verified), []byte(marker), 0o600)
		}
		if err := s.cycle(context.Background()); !errors.Is(err, errWaiting) {
			t.Fatalf("cycle: %v", err)
		}
		for _, c := range f.calls() {
			if c.Argv[0] == "run" || strings.HasPrefix(c.Stdin, "BEGIN;\n") {
				t.Fatalf("went on to %v", c.Argv)
			}
		}
	}
	// A marker that is not root's 0600 file does not count.
	write(t, f.path(verified), []byte(`{"image": "`+apiImage+`"}`), 0o644)
	if err := s.cycle(context.Background()); !errors.Is(err, errWaiting) {
		t.Fatalf("cycle: %v", err)
	}
	write(t, f.path(verified), []byte(`{"image": "`+apiImage+`"}`), 0o600)
	if err := s.cycle(context.Background()); err == nil || err.Error() != "origin stopped" {
		t.Fatalf("cycle: %v", err)
	}
	if runs := f.runs(cardOrigin.Name); len(runs) != 1 || lastArg(runs[0])[0] != apiImage {
		t.Fatalf("card runs %v", runs)
	}
	if len(f.runs(canaryName)) != 0 {
		t.Fatal("the card ran a canary")
	}
}

func TestFollowRestartsWhenTheAPIImageChanges(t *testing.T) {
	approvalTick, followTick = 20*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { approvalTick, followTick = 2*time.Second, 30*time.Second })
	f := newFixture(t, "space", true)
	f.answer(func(a *answers) { a.ProviderLife = "30s" })
	s, _ := f.supervisor(t, "space")
	done := make(chan error)
	go func() { done <- s.cycle(context.Background()) }()
	f.waitStatus(t, "space", func(m map[string]any) bool { return m["state"] == "ready" })
	f.answer(func(a *answers) { a.APIImage = newImage })
	select {
	case err := <-done:
		if !errors.Is(err, errImageChanged) {
			t.Fatalf("cycle: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no restart")
	}
	if _, err := os.Stat(filepath.Join(f.state, "role")); !os.IsNotExist(err) {
		t.Fatal("reader login left behind")
	}
}

func TestPinnedIgnoresAnAPIImageChangeWhileRunning(t *testing.T) {
	approvalTick, followTick = 20*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { approvalTick, followTick = 2*time.Second, 30*time.Second })
	f := newFixture(t, "card", false)
	f.answer(func(a *answers) { a.ProviderLife = "1s" })
	s, _ := f.supervisor(t, "card")
	done := make(chan error)
	go func() { done <- s.cycle(context.Background()) }()
	f.waitStatus(t, "card", func(m map[string]any) bool { return m["state"] == "ready" })
	// publish(): the directory and socket now belong to root and the card source's group.
	for p, mode := range map[string]os.FileMode{cardOrigin.Feed: 0o750, cardOrigin.Socket: 0o660} {
		st, err := os.Stat(f.path(p))
		uid, gid, _ := s.h.Owner(f.path(p))
		if err != nil || st.Mode().Perm() != mode || uid != 0 || gid != cardGID {
			t.Fatalf("%s: %v %v %d:%d", p, st.Mode(), err, uid, gid)
		}
	}
	f.answer(func(a *answers) { a.APIImage = newImage })
	if err := <-done; err == nil || err.Error() != "origin stopped" {
		t.Fatalf("cycle: %v", err)
	}
	// The next start refuses the unreviewed image, as the Python container() check does.
	if err := s.cycle(context.Background()); err == nil || err.Error() != "api image" {
		t.Fatalf("cycle: %v", err)
	}
	if n := len(f.runs(cardOrigin.Name)); n != 1 {
		t.Fatalf("provider ran %d times", n)
	}
}

func TestAnApprovalChangeStopsTheOrigin(t *testing.T) {
	approvalTick = 20 * time.Millisecond
	t.Cleanup(func() { approvalTick = 2 * time.Second })
	f := newFixture(t, "space", false)
	f.answer(func(a *answers) { a.ProviderLife = "30s" })
	s, _ := f.supervisor(t, "space")
	done := make(chan error)
	go func() { done <- s.cycle(context.Background()) }()
	f.waitStatus(t, "space", func(m map[string]any) bool { return m["state"] == "ready" })
	data, err := os.ReadFile(f.path(spaceOrigin.Approved))
	if err != nil {
		t.Fatal(err)
	}
	write(t, f.path(spaceOrigin.Approved), []byte(strings.Replace(string(data), `"validFrom": 100`, `"validFrom": 101`, 1)), 0o600)
	select {
	case err := <-done:
		if err == nil || err.Error() != "approval changed" {
			t.Fatalf("cycle: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
	if st := f.statusOf("space"); st["state"] != "stopped" {
		t.Fatalf("status %v", st)
	}
}

func TestHealth(t *testing.T) {
	f := newFixture(t, "space", false)
	h := f.host(nil)
	if health(h, "space") != 1 || health(h, "other") != 2 {
		t.Fatal("health without status")
	}
	for state, want := range map[string]int{"ready": 0, "starting": 1, "stopped": 1} {
		writeStatus(h, "space", state, apiImage, "")
		if got := health(h, "space"); got != want {
			t.Fatalf("%s: %d", state, got)
		}
	}
	if health(h, "card") != 1 {
		t.Fatal("card shares the Space status")
	}
}

// The approval is checked again once the provider is ready, before anything is handed over.
func TestAnApprovalChangeBeforeReadyHandsNothingOver(t *testing.T) {
	for _, kind := range []string{"space", "card"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, kind, false)
			spec := spaceOrigin
			if kind == "card" {
				spec = cardOrigin
			}
			f.answer(func(a *answers) {
				a.EditBeforeReady = []string{f.path(spec.Approved), `"validFrom": 100`, `"validFrom": 101`}
			})
			s, _ := f.supervisor(t, kind)
			if err := s.cycle(context.Background()); err == nil || err.Error() != "approval changed" {
				t.Fatalf("cycle: %v", err)
			}
			for _, c := range f.chownLog() {
				if strings.Contains(c, " -1 ") || strings.HasSuffix(c, " 0 995") {
					t.Fatalf("handed over: %s", c)
				}
			}
			if st := f.statusOf(kind); st["state"] != "stopped" {
				t.Fatalf("status %v", st)
			}
		})
	}
}

// A provider that never says ready is stopped and cleaned up like any failed start.
func TestProviderNotReady(t *testing.T) {
	for _, ready := range []string{"", "starting\n"} {
		f := newFixture(t, "card", false)
		f.answer(func(a *answers) { a.Ready = ready })
		s, _ := f.supervisor(t, "card")
		if err := s.cycle(context.Background()); err == nil || err.Error() != "provider not ready" {
			t.Fatalf("cycle: %v", err)
		}
		if _, err := os.Stat(filepath.Join(f.state, "role")); !os.IsNotExist(err) {
			t.Fatal("reader login left behind")
		}
		for _, p := range []string{cardOrigin.Auth, cardOrigin.Feed} {
			if _, err := os.Lstat(f.path(p)); !os.IsNotExist(err) {
				t.Fatalf("%s left behind", p)
			}
		}
	}
}
