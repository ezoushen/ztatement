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
	f.answer(func(a *answers) { a.APIImage, a.ProviderLife = newImage, "1s" })
	s, _ := f.supervisor(t, "space")
	done := make(chan error)
	go func() { done <- s.cycle(context.Background()) }()
	f.waitStatus(t, "space", func(m map[string]any) bool { return m["state"] == "ready" })
	// While it serves, the marker names the image and the pin.
	marker, _, err := s.h.load(verified)
	if err != nil || !same(marker, s.verifiedMark(newImage)) || len(marker["pin"].(string)) != 64 {
		t.Fatalf("verified marker %v %v", marker, err)
	}
	if err := <-done; err == nil || err.Error() != "origin stopped" {
		t.Fatalf("cycle: %v", err)
	}
	// A stopped Space origin vouches for nothing.
	if _, err := os.Lstat(f.path(verified)); !os.IsNotExist(err) {
		t.Fatal("verified marker kept after the stop")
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

// writeMark writes the marker a passed Space canary would write for image.
func (f *fixture) writeMark(t *testing.T, s *Supervisor, image string) {
	t.Helper()
	text, err := pyDumps(s.verifiedMark(image), ", ", ": ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, f.path(verified), []byte(text), 0o600)
}

func TestCanaryMismatchKeepsTheOriginStopped(t *testing.T) {
	for name, change := range map[string]func(*answers){
		"mismatch": func(a *answers) { a.Canary, a.CanaryExit = "mismatch\n", 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "space", true)
			// An earlier pass on this image must not survive a failed canary.
			s, _ := f.supervisor(t, "space")
			f.writeMark(t, s, apiImage)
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
	good, _ := pyDumps(s.verifiedMark(apiImage), ", ", ": ")
	other, _ := pyDumps(s.verifiedMark(newImage), ", ", ": ")
	// The marker a canary under another pin wrote for the same image.
	stale := strings.Replace(good, s.verifiedMark(apiImage)["pin"].(string), strings.Repeat("0", 64), 1)
	for _, marker := range []string{"", other, stale, `{"image": "` + apiImage + `"}`, strings.Replace(good, "}", `, "extra": 1}`, 1)} {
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
	write(t, f.path(verified), []byte(good), 0o644)
	if err := s.cycle(context.Background()); !errors.Is(err, errWaiting) {
		t.Fatalf("cycle: %v", err)
	}
	write(t, f.path(verified), []byte(good), 0o600)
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

// Every canary failure other than "mismatch" keeps the provider stopped too, but is tried again
// on the same image: a Docker error, a crash, a wrong answer or no answer in time.
func TestCanaryFailureIsTriedAgain(t *testing.T) {
	canaryTimeout = 300 * time.Millisecond
	t.Cleanup(func() { canaryTimeout = 60 * time.Second })
	for name, change := range map[string]func(*answers){
		"unavailable":       func(a *answers) { a.Canary, a.CanaryExit = "", 1 },
		"docker error":      func(a *answers) { a.Canary, a.CanaryExit = "", 125 },
		"match, exit 1":     func(a *answers) { a.Canary, a.CanaryExit = "match\n", 1 },
		"mismatch, exit 0":  func(a *answers) { a.Canary, a.CanaryExit = "mismatch\n", 0 },
		"no answer":         func(a *answers) { a.Canary, a.CanaryExit = "", 0 },
		"hangs silent":      func(a *answers) { a.Canary, a.CanaryLife = "", "20s" },
		"hangs after match": func(a *answers) { a.Canary, a.CanaryLife = "match\n", "20s" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, "space", true)
			f.answer(change)
			var out syncBuffer
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan int, 1)
			stopped := make(chan struct{})
			h := f.host(&out)
			// Hold the third retry backoff so the stopped status written before h.Sleep is
			// observed deterministically instead of racing the fake's 1 ms sleep against polling.
			sleeps := 0
			h.Sleep = func(ctx context.Context, d time.Duration) error {
				if d == 15*time.Second {
					sleeps++
					if sleeps == 3 {
						close(stopped)
						<-ctx.Done()
						return ctx.Err()
					}
				}
				return sleep(ctx, time.Millisecond)
			}
			go func() { done <- serve(ctx, h, "space") }()
			finished := false
			stop := func() {
				if !finished {
					finished = true
					cancel()
					<-done
				}
			}
			defer stop()
			// Three runs on the same image, each well under the 20 s a hanging canary would take.
			select {
			case <-stopped:
			case <-time.After(15 * time.Second):
				stop()
				t.Fatalf("canary ran %d times; last status %v", len(f.runs(canaryName)), f.statusOf("space"))
			}
			st := f.statusOf("space")
			stop()
			if n := len(f.runs(canaryName)); n != 3 {
				t.Fatalf("canary ran %d times", n)
			}
			if st == nil || st["state"] != "stopped" || st["reason"] != "canary unavailable" || len(f.runs(spaceOrigin.Name)) != 0 {
				t.Fatalf("status %v, provider runs %d", st, len(f.runs(spaceOrigin.Name)))
			}
			if _, err := os.Lstat(f.path(verified)); !os.IsNotExist(err) {
				t.Fatal("verified marker written")
			}
			if _, err := os.Stat(filepath.Join(f.state, "role")); !os.IsNotExist(err) {
				t.Fatal("reader login left behind")
			}
			if strings.Contains(out.String(), "canary did not match") {
				t.Fatalf("refused the image: %q", out.String())
			}
		})
	}
}

// A canary that cannot even start is a failure to try again, not a refusal of the image.
func TestCanaryThatCannotStart(t *testing.T) {
	f := newFixture(t, "space", true)
	s, _ := f.supervisor(t, "space")
	s.h.Docker = f.path("/bin/missing")
	err := s.canary(context.Background(), "net", "marker", apiImage, "postgres://x", readerKey)
	var refused errCanary
	if !errors.Is(err, errCanaryUnavailable) || errors.As(err, &refused) {
		t.Fatalf("canary: %v", err)
	}
}

// A provider that hangs without its ready line is stopped at the deadline.
func TestProviderHangsWithoutReady(t *testing.T) {
	readyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { readyTimeout = 30 * time.Second })
	f := newFixture(t, "card", false)
	f.answer(func(a *answers) { a.Ready, a.ProviderLife = "", "20s" })
	s, _ := f.supervisor(t, "card")
	began := time.Now()
	if err := s.cycle(context.Background()); err == nil || err.Error() != "provider not ready" {
		t.Fatalf("cycle: %v", err)
	}
	if d := time.Since(began); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

// The Space origin removes the marker before anything else, so a failed start leaves none.
func TestSpaceDropsTheMarkerFirst(t *testing.T) {
	f := newFixture(t, "space", true)
	s, _ := f.supervisor(t, "space")
	f.writeMark(t, s, apiImage)
	s.h.Hostname = func() (string, error) { return "other-host", nil }
	if err := s.cycle(context.Background()); err == nil || err.Error() != "preflight" && err.Error() != "not the source host" {
		t.Fatalf("cycle: %v", err)
	}
	if _, err := os.Lstat(f.path(verified)); !os.IsNotExist(err) {
		t.Fatal("verified marker kept")
	}
	// A marker that cannot be removed stops the start before the image, the login or a container;
	// only the stop cleanup runs.
	if err := os.MkdirAll(filepath.Join(f.path(verified), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.h.Hostname = func() (string, error) { return "source-example.example", nil }
	if err := s.cycle(context.Background()); err == nil || !strings.HasPrefix(err.Error(), "follow marker") {
		t.Fatalf("cycle: %v", err)
	}
	for _, c := range f.calls() {
		if c.Argv[0] == "run" || strings.HasPrefix(c.Stdin, "BEGIN;\n") || strings.Contains(strings.Join(c.Argv, " "), "service=api") {
			t.Fatalf("went on to %v", c.Argv)
		}
	}
}

// A start that passed TimeoutStartSec hands nothing over and never reports ready, even when the
// provider's ready line comes after all.
func TestLateStartHandsNothingOver(t *testing.T) {
	startTimeout = 3 * time.Second
	t.Cleanup(func() { startTimeout = 120 * time.Second })
	for _, kind := range []string{"space", "card"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, kind, false)
			f.answer(func(a *answers) { a.ReadyDelay, a.ProviderLife = "4s", "10s" })
			s, _ := f.supervisor(t, kind)
			if err := s.cycle(context.Background()); err == nil || err.Error() != "start timed out" {
				t.Fatalf("cycle: %v", err)
			}
			for _, c := range f.chownLog() {
				if strings.Contains(c, " -1 ") || strings.HasSuffix(c, " 0 995") {
					t.Fatalf("handed over: %s", c)
				}
			}
		})
	}
}
