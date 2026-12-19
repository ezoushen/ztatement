package main

// The start and stop sequences of ops/standing_origin.py (space) and ops/card_supervisor.py
// (card), step for step, plus the image follow and canary that the Compose deployment adds.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

type originSpec struct {
	Kind, Name, Reader, MarkerPrefix, Approved, Auth, Feed, Socket, Entry string
	UID, GID                                                              int
}

var spaceOrigin = originSpec{
	Kind: "space", Name: "ztatement-standing-origin", Reader: "ztatement_reader",
	MarkerPrefix: "ztatement-standing-", Approved: "/var/lib/ztatement-site/standing/approved",
	Auth: "/run/rakazo-ztatement", Feed: "/run/ztatement", Socket: "/run/ztatement/space-provider.sock",
	Entry: "/release/ops/origin.mjs", UID: 59000, GID: 59001,
}

var cardOrigin = originSpec{
	Kind: "card", Name: "ztatement-card-origin", Reader: "ztatement_card_reader",
	MarkerPrefix: "ztatement-card-", Approved: "/var/lib/ztatement-site/card/approved",
	Auth: "/run/rakazo-ztatement-card", Feed: "/run/ztatement-card", Socket: "/run/ztatement-card/provider.sock",
	Entry: "/release/ops/card_origin.mjs", UID: 59010, GID: 59011,
}

const (
	canaryName  = "ztatement-standing-canary"
	canaryEntry = "/release/ops/canary.mjs"
	statusDir   = "/run/ztatement-supervisor"
	followDir   = "/run/ztatement-follow"
	verified    = "/run/ztatement-follow/verified"
	cardGroup   = "ztatement-card-source"
)

// errCanary means the canary found the pinned message different in this api image; the origin
// stays stopped until the image changes.
type errCanary struct{ image string }

func (e errCanary) Error() string { return "canary did not match " + e.image }

// errCanaryUnavailable is any other canary failure: no start, no answer in time, a crash or an
// unknown answer. The origin stays stopped and tries again after 15 seconds.
var errCanaryUnavailable = errors.New("canary unavailable")

var errImageChanged = errors.New("api image changed")

// errLifetime is RuntimeMaxSec=23h.
var errLifetime = errors.New("23 hours passed")

// How often the running checks look at the approval and, with follow, at the api image, and how
// long the canary and the provider's ready line may take.
var (
	approvalTick  = 2 * time.Second
	followTick    = 30 * time.Second
	canaryTimeout = 60 * time.Second
	readyTimeout  = 30 * time.Second
	startTimeout  = 120 * time.Second // TimeoutStartSec
)

// errWaiting means the card origin has no passed canary for the running api image yet.
var errWaiting = errors.New("waiting for the Space canary")

// Supervisor runs one origin. Its fields are fixed for one run of the program.
type Supervisor struct {
	h       *Host
	spec    originSpec
	cfg     *Config
	origin  *Origin
	profile *Profile
}

func newSupervisor(h *Host, kind string) (*Supervisor, error) {
	cfg, err := h.config()
	if err != nil {
		return nil, err
	}
	s := &Supervisor{h: h, cfg: cfg}
	switch kind {
	case "space":
		s.spec, s.origin = spaceOrigin, cfg.Space
	case "card":
		s.spec, s.origin = cardOrigin, cfg.Card
	default:
		return nil, errors.New("unknown origin")
	}
	if s.origin == nil {
		return nil, errors.New("origin not configured")
	}
	release := h.path(s.origin.Release)
	if err := manifest(release); err != nil {
		return nil, err
	}
	if kind == "space" && s.origin.Inline != nil {
		s.profile, err = inlineProfile(release, s.origin)
		s.spec.UID, s.spec.GID = s.origin.providerIDs()
	} else {
		s.profile, err = profile(release, kind == "space")
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// providerImage is the image the provider runs in: the api image, or the image an inline-profile
// release's console names (its standing_origin.py checks the api image but runs that one).
func (s *Supervisor) providerImage(api string) string {
	if s.origin.Inline != nil {
		return s.origin.Inline.ProviderImage
	}
	return api
}

// preflight is main(), which both the start and the stop run: root, the named source host,
// and the local Docker daemon only.
func (s *Supervisor) preflight(ctx context.Context) error {
	h := s.h
	name, err := h.Hostname()
	if err != nil || h.Euid() != 0 {
		return errors.New("preflight")
	}
	if short := splitHost(name); short != s.profile.SourceHost {
		return errors.New("not the source host")
	}
	if h.Getenv("DOCKER_HOST") != "" || h.Getenv("DOCKER_CONTEXT") != "" {
		return errors.New("docker endpoint")
	}
	endpoint, err := h.checked(ctx, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil || len(endpoint) < 7 || endpoint[:7] != "unix://" {
		return errors.New("docker endpoint")
	}
	return nil
}

func splitHost(name string) string {
	for i, c := range name {
		if c == '.' {
			return name[:i]
		}
	}
	return name
}

// image is the api image the origin runs in: the reviewed digest, or with follow the image of
// the running, healthy api container. Nothing is pulled either way.
func (s *Supervisor) image(ctx context.Context) (string, error) {
	if !s.cfg.Follow {
		if _, err := s.h.container(ctx, "api", s.origin.API); err != nil {
			return "", err
		}
		return s.origin.API, nil
	}
	return s.h.followImage(ctx)
}

func (h *Host) followImage(ctx context.Context) (string, error) {
	cid, err := h.serviceContainer(ctx, "api")
	if err != nil {
		return "", err
	}
	image, err := h.checked(ctx, "inspect", "--format", "{{.Image}}", cid)
	if err != nil || !digestRE.MatchString(image) {
		return "", errors.New("api image")
	}
	health, err := h.checked(ctx, "inspect", "--format", "{{.State.Health.Status}}", cid)
	if err != nil || health != "healthy" {
		return "", errors.New("api not healthy")
	}
	return image, nil
}

// marker is the approval tag: the binding's approval (space) or the card request.
func (s *Supervisor) marker(data map[string]any) string {
	request, _ := data["request"].(string)
	return s.spec.MarkerPrefix + request
}

// approvals reads and checks everything a start needs. It returns the grant to hand over, the
// approval and its optional direct record for the running check, and the card's bound scope.
type approvals struct {
	data, direct, bound, grant map[string]any
	marker                     string
}

func (s *Supervisor) approvals() (*approvals, error) {
	h, now := s.h, s.h.Now().Unix()
	data, _, err := h.load(s.spec.Approved)
	if err != nil {
		return nil, err
	}
	a := &approvals{data: data}
	if s.spec.Kind == "card" {
		if a.bound, err = h.cardScope(s.profile); err != nil {
			return nil, err
		}
		if a.grant, err = authorizeCard(s.profile, a.bound, data, now); err != nil {
			return nil, err
		}
		a.marker = s.marker(data)
		return a, nil
	}
	config, _, err := h.load("/etc/ztatement-space/binding.json")
	if err != nil {
		return nil, err
	}
	approval, err := spaceBinding(config, s.origin.Release)
	if err != nil {
		return nil, err
	}
	a.marker = spaceOrigin.MarkerPrefix + approval
	grant, err := authorizeSpace(s.profile, config, data, now)
	if err != nil {
		return nil, err
	}
	a.grant = copyMap(grant)
	extra := filepath.Join(filepath.Dir(s.spec.Approved), "direct")
	if _, err := os.Lstat(h.path(extra)); err == nil {
		if a.direct, _, err = h.load(extra); err != nil {
			return nil, err
		}
		start, err := directStart(s.origin.Review, a.direct, data["request"].(string), grant, now)
		if err != nil {
			return nil, err
		}
		a.grant["directFrom"] = json.Number(fmt.Sprint(start))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return a, nil
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// still is the running check: the approval and any direct record are unchanged.
func (s *Supervisor) still(a *approvals) error {
	data, _, err := s.h.load(s.spec.Approved)
	if err != nil || !same(data, a.data) {
		return errors.New("approval changed")
	}
	if a.direct != nil {
		direct, _, err := s.h.load(filepath.Join(filepath.Dir(s.spec.Approved), "direct"))
		if err != nil || !same(direct, a.direct) {
			return errors.New("direct approval changed")
		}
	}
	return nil
}

// cycle is one start of the unit: checks, cleanup of an earlier run, a fresh login, the provider
// and the running checks, until something fails, the image moves (follow) or 23 hours pass.
// It always ends with the stop cleanup, as ExecStopPost does.
func (s *Supervisor) cycle(ctx context.Context) (err error) {
	h, spec := s.h, s.spec
	defer func() {
		if cerr := s.stop(context.Background()); err == nil {
			err = cerr
		}
	}()
	lifetime, cancel := context.WithTimeout(ctx, 23*time.Hour)
	defer cancel()
	start, cancelStart := context.WithTimeout(lifetime, startTimeout)
	defer cancelStart()

	// No card origin may start on what an earlier Space start verified.
	if spec.Kind == "space" && s.cfg.Follow {
		if err := s.dropVerified(); err != nil {
			return err
		}
	}
	if err := s.preflight(start); err != nil {
		return err
	}
	a, err := s.approvals()
	if err != nil {
		return err
	}
	for _, id := range []struct {
		file string
		n    int
	}{{PASSWD, spec.UID}, {GROUP, spec.GID}} {
		ok, err := h.absent(id.file, id.n)
		if err != nil || !ok {
			return errors.New("container ids in use")
		}
	}
	image, err := s.image(start)
	if err != nil {
		return err
	}
	if spec.Kind == "card" && s.cfg.Follow {
		if err := s.verifiedFor(image); err != nil {
			return err
		}
	}
	if err := s.cleanup(start); err != nil {
		return err
	}
	if err := s.prepare(a); err != nil {
		return err
	}
	pg, err := h.container(start, "postgres", s.origin.PG)
	if err != nil {
		return err
	}
	network, connection, err := h.readerLogin(start, pg, spec.Reader, a.marker)
	if err != nil {
		return err
	}
	key, _ := a.data["readerKey"].(string)
	if spec.Kind == "space" && s.cfg.Follow {
		if err := s.canary(start, network, a.marker, image, connection, key); err != nil {
			return err
		}
	}
	child, err := s.provider(lifetime, network, a.marker, s.providerImage(image), connection, key)
	if err != nil {
		return err
	}
	exited := make(chan struct{})
	go func() {
		child.wait() //nolint:errcheck // only its end matters
		close(exited)
	}()
	defer func() {
		child.cmd.Process.Kill() //nolint:errcheck // the stop cleanup stops the container itself
		<-exited
	}()
	// TimeoutStartSec=120s: a start that took longer hands nothing over and never reports ready.
	if start.Err() != nil {
		return errors.New("start timed out")
	}
	if err := s.ready(a); err != nil {
		return err
	}
	h.say("%s origin ready on %s", spec.Kind, image)
	s.status("ready", image, "")
	return s.watch(lifetime, exited, a, image)
}

// verifiedFor lets the card origin start only on the image the Space canary passed, under the
// pin both origins are configured with now.
func (s *Supervisor) verifiedFor(image string) error {
	data, _, err := s.h.load(verified)
	if err != nil || !same(data, s.verifiedMark(image)) {
		return errWaiting
	}
	return nil
}

// verifiedMark is the marker's content: the image and a digest of the canary pin.
func (s *Supervisor) verifiedMark(image string) map[string]any {
	p := s.cfg.Canary
	pin, _ := pyDumps(map[string]any{
		"group": p.Group, "bot": p.Bot, "messageId": p.MessageID, "textSha256": p.TextSha256,
	}, ",", ":")
	return map[string]any{"image": image, "pin": sha(pin)}
}

// dropVerified removes the marker; anything but its absence is an error.
func (s *Supervisor) dropVerified() error {
	if err := os.Remove(s.h.path(verified)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("follow marker: %w", err)
	}
	return nil
}

// prepare makes the two run directories, the approval tag and the files the provider reads.
func (s *Supervisor) prepare(a *approvals) error {
	h, spec := s.h, s.spec
	feedMode := os.FileMode(0o750)
	if spec.Kind == "card" {
		feedMode = 0o700
	}
	for _, d := range []struct {
		path  string
		owner int
		mode  os.FileMode
	}{{spec.Auth, 0, 0o750}, {spec.Feed, spec.UID, feedMode}} {
		full := h.path(d.path)
		if err := os.Mkdir(full, 0o700); err != nil {
			return fmt.Errorf("run directory: %w", err)
		}
		if d.path == spec.Auth {
			if err := os.WriteFile(filepath.Join(full, "approval"), []byte(a.marker), 0o600); err != nil {
				return fmt.Errorf("approval tag: %w", err)
			}
		}
		if err := h.Chown(full, d.owner, spec.GID); err != nil {
			return fmt.Errorf("run directory: %w", err)
		}
		if err := os.Chmod(full, d.mode); err != nil {
			return fmt.Errorf("run directory: %w", err)
		}
	}
	files := []struct {
		name  string
		value any
	}{{"grant.json", a.grant}}
	if spec.Kind == "card" {
		files = append(files, struct {
			name  string
			value any
		}{"binding.json", map[string]any{"bot": a.bound["bot"]}})
	}
	for _, f := range files {
		text, err := pyDumps(f.value, ", ", ": ")
		if err != nil {
			return err
		}
		full := filepath.Join(h.path(spec.Auth), f.name)
		out, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("grant file: %w", err)
		}
		_, werr := out.WriteString(text)
		if cerr := out.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("grant file: %w", werr)
		}
		if err := h.Chown(full, 0, spec.GID); err != nil {
			return fmt.Errorf("grant file: %w", err)
		}
		if err := os.Chmod(full, 0o440); err != nil {
			return fmt.Errorf("grant file: %w", err)
		}
	}
	return nil
}

// runArgs is the Python supervisors' `docker run` for the provider, and for the canary.
func (s *Supervisor) runArgs(name, network, marker, image, entry string, feed bool) []string {
	spec, h := s.spec, s.h
	args := []string{
		"run", "--rm", "-i", "--pull=never", "--read-only", "--cap-drop=ALL",
		"--security-opt=no-new-privileges", "--log-driver=none", "--pids-limit=100", "--memory=512m",
		"--network=" + network, fmt.Sprintf("--user=%d:%d", spec.UID, spec.GID),
		"--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777",
		"--mount", "type=bind,src=" + h.path(s.origin.Release) + ",dst=/release,readonly",
		"--mount", "type=bind,src=" + h.path(spec.Auth) + ",dst=" + spec.Auth + ",readonly",
	}
	if feed {
		args = append(args, "--mount", "type=bind,src="+h.path(spec.Feed)+",dst="+spec.Feed)
	}
	return append(args, "--name", name, "--workdir", "/release", "--entrypoint=node",
		"--label", "org.ztatement.scope="+marker, image, entry)
}

// child is a started docker CLI whose output is read in the background: the first line as soon as
// it arrives, then the rest, so that Wait runs only after every read from the pipe has ended.
type child struct {
	cmd   *exec.Cmd
	first chan string   // the first line, or "" when the output ends without one
	done  chan struct{} // closed when the output has ended
}

func (s *Supervisor) start(ctx context.Context, args []string, input any) (*child, error) {
	cmd := exec.CommandContext(ctx, s.h.Docker, args...)
	cmd.Env = s.h.dockerEnv()
	cmd.Stderr = nil
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}
	c := &child{cmd: cmd, first: make(chan string, 1), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		r := bufio.NewReaderSize(stdout, 4096)
		text, err := r.ReadSlice('\n')
		if err != nil {
			text = nil
		}
		c.first <- string(text)
		io.Copy(io.Discard, r) //nolint:errcheck // drained until the process ends
	}()
	payload, err := pyDumps(input, ", ", ": ")
	if err == nil {
		_, err = io.WriteString(stdin, payload)
	}
	if cerr := stdin.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		c.stop() //nolint:errcheck
		return nil, fmt.Errorf("provider input: %w", err)
	}
	return c, nil
}

// wait reaps the process once its output has ended. It is called once per child.
func (c *child) wait() error {
	<-c.done
	return c.cmd.Wait()
}

func (c *child) stop() error {
	c.cmd.Process.Kill() //nolint:errcheck // it may have ended already
	return c.wait()
}

// canary runs the reference match in the candidate image under the fresh Space login, before
// the origin serves. Only "match" lets the origin start; the result is recorded for the card.
// Only "mismatch" refuses the image itself; every other failure is tried again.
func (s *Supervisor) canary(ctx context.Context, network, marker, image, connection, key string) error {
	ctx, cancel := context.WithTimeout(ctx, canaryTimeout)
	defer cancel()
	pin := s.cfg.Canary
	input := ordered{{"reader", connection}, {"key", key}, {"pin", map[string]any{
		"group": pin.Group, "bot": pin.Bot, "messageId": pin.MessageID, "textSha256": pin.TextSha256,
	}}}
	c, err := s.start(ctx, s.runArgs(canaryName, network, marker, image, canaryEntry, false), input)
	if err != nil {
		return errCanaryUnavailable
	}
	// The context kills the process at the deadline, which ends its output.
	answer := <-c.first
	werr := c.wait()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return errCanaryUnavailable
	case answer == "match\n" && werr == nil:
		return s.writeVerified(image)
	case answer == "mismatch\n" && errors.As(werr, &exit) && exit.ExitCode() == 1:
		return errCanary{image}
	}
	return errCanaryUnavailable
}

func (s *Supervisor) writeVerified(image string) error {
	dir := s.h.path(followDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("follow marker: %w", err)
	}
	text, _ := pyDumps(s.verifiedMark(image), ", ", ": ")
	tmp := filepath.Join(dir, ".verified")
	os.Remove(tmp) //nolint:errcheck
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return fmt.Errorf("follow marker: %w", err)
	}
	return os.Rename(tmp, s.h.path(verified))
}

func (s *Supervisor) provider(ctx context.Context, network, marker, image, connection, key string) (*child, error) {
	// json.dumps({"reader": connection, "key": key}), in that order.
	c, err := s.start(ctx, s.runArgs(s.spec.Name, network, marker, image, s.spec.Entry, true),
		ordered{{"reader", connection}, {"key", key}})
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()
	select {
	case answer := <-c.first:
		if answer == "ready\n" {
			return c, nil
		}
	case <-timer.C:
	}
	c.stop() //nolint:errcheck
	return nil, errors.New("provider not ready")
}

// ready is the checks after the provider's ready line, then the hand-over to the source.
func (s *Supervisor) ready(a *approvals) error {
	h, spec := s.h, s.spec
	st, err := os.Lstat(h.path(spec.Socket))
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return errors.New("provider socket")
	}
	if err := s.still(a); err != nil {
		return err
	}
	if spec.Kind == "card" {
		return s.publish()
	}
	return s.handOver()
}

// handOver is the Space source unit's ExecStartPre: give the source's group the run directory
// and socket, only while they still belong to the provider's ids.
func (s *Supervisor) handOver() error {
	return s.regroup(s.spec.GID, s.origin.SourceGID)
}

func (s *Supervisor) regroup(from, to int) error {
	for _, p := range []string{s.spec.Feed, s.spec.Socket} {
		full := s.h.path(p)
		st, err := os.Lstat(full)
		if err != nil {
			return fmt.Errorf("hand over: %w", err)
		}
		uid, gid, err := s.h.Owner(full)
		if err == nil && st.Mode()&os.ModeSymlink == 0 && uid == s.spec.UID && gid == from {
			if err := s.h.Chown(full, -1, to); err != nil {
				return fmt.Errorf("hand over: %w", err)
			}
		}
	}
	return nil
}

// publish is card_supervisor.publish(): hand the directory and socket to root and the source's group.
func (s *Supervisor) publish() error {
	h, spec := s.h, s.spec
	gid, err := h.group(GROUP, cardGroup)
	if err != nil {
		return err
	}
	feed := h.path(spec.Feed)
	if err := h.Chown(feed, 0, gid); err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	if err := os.Chmod(feed, 0o750); err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	sock := h.path(spec.Socket)
	st, err := os.Lstat(sock)
	uid, _, oerr := h.Owner(sock)
	if err != nil || oerr != nil || st.Mode()&os.ModeSocket == 0 || uid != spec.UID {
		return errors.New("publish socket")
	}
	if err := h.Chown(sock, 0, gid); err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	return os.Chmod(sock, 0o660)
}

// watch is the running loop: the approval every 2 s and, with follow, the api image every 30 s.
func (s *Supervisor) watch(ctx context.Context, exited <-chan struct{}, a *approvals, image string) error {
	tick := time.NewTicker(approvalTick)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return errLifetime
			}
			return ctx.Err()
		case <-exited:
			return errors.New("origin stopped")
		case <-tick.C:
			if err := s.still(a); err != nil {
				return err
			}
			if s.cfg.Follow && time.Since(last) >= followTick {
				last = time.Now()
				now, err := s.h.followImage(ctx)
				if err == nil && now != image {
					return errImageChanged
				}
			}
		}
	}
}

var cardMarker = regexp.MustCompile(`^ztatement-card-[a-f0-9]{64}$`)

// stop is the stop cleanup (ExecStopPost) for whatever an earlier run left behind.
func (s *Supervisor) stop(ctx context.Context) error {
	s.status("stopped", "", "")
	// A stopped Space origin vouches for no image.
	var derr error
	if s.spec.Kind == "space" && s.cfg.Follow {
		derr = s.dropVerified()
	}
	if err := s.preflight(ctx); err != nil {
		return err
	}
	if err := s.cleanup(ctx); err != nil {
		return err
	}
	return derr
}

func (s *Supervisor) cleanup(ctx context.Context) error {
	if s.spec.Kind == "card" {
		marker, err := s.tagged()
		if err != nil || marker == "" {
			return err
		}
		return s.cleanupCard(ctx, marker)
	}
	return s.cleanupSpace(ctx)
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// removeFile removes a root file of the run directory, as both Python cleanups do.
func (s *Supervisor) removeFile(p string) error {
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || !s.h.root(p) {
		return errors.New("run file")
	}
	return os.Remove(p)
}

func (s *Supervisor) stopContainer(ctx context.Context, name, marker string) error {
	cid, err := s.h.checked(ctx, "ps", "-aq", "--filter", "name=^/"+name+"$",
		"--filter", "label=org.ztatement.scope="+marker)
	if err != nil {
		return err
	}
	if cid != "" {
		_, err = s.h.checked(ctx, "stop", "--time=5", cid)
	}
	return err
}

func (s *Supervisor) removeSocket(allowed ...int) error {
	sock := s.h.path(s.spec.Socket)
	if !exists(sock) {
		return nil
	}
	st, err := os.Lstat(sock)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return errors.New("socket")
	}
	uid, _, err := s.h.Owner(sock)
	if err != nil {
		return errors.New("socket owner")
	}
	for _, a := range allowed {
		if uid == a {
			return os.Remove(sock)
		}
	}
	return errors.New("socket owner")
}

// cleanupSpace is standing_origin.cleanup(): only the container and login of this approval.
func (s *Supervisor) cleanupSpace(ctx context.Context) error {
	h, spec := s.h, s.spec
	config, _, err := h.load("/etc/ztatement-space/binding.json")
	if err != nil {
		return err
	}
	approval, err := spaceBinding(config, s.origin.Release)
	if err != nil {
		return err
	}
	marker := spec.MarkerPrefix + approval
	auth, feed := h.path(spec.Auth), h.path(spec.Feed)
	tag := filepath.Join(auth, "approval")
	if exists(auth) || exists(feed) {
		text, err := os.ReadFile(tag)
		st, serr := os.Stat(tag)
		if err != nil || serr != nil || !st.Mode().IsRegular() || !h.root(tag) || string(text) != marker {
			return errors.New("approval tag")
		}
	}
	if exists(feed) {
		// The Space source unit's ExecStopPost: return the directory and socket to the provider's group.
		if err := s.regroup(s.origin.SourceGID, s.spec.GID); err != nil && exists(h.path(spec.Socket)) {
			return err
		}
	}
	if err := s.removeFile(filepath.Join(auth, "grant.json")); err != nil {
		return err
	}
	if err := s.stopContainer(ctx, s.spec.Name, marker); err != nil {
		return err
	}
	if s.cfg.Follow {
		if err := s.stopContainer(ctx, canaryName, marker); err != nil {
			return err
		}
	}
	if err := s.removeSocket(spec.UID); err != nil {
		return err
	}
	if exists(feed) {
		if err := os.Remove(feed); err != nil {
			return fmt.Errorf("feed: %w", err)
		}
	}
	if exists(auth) {
		if err := os.Remove(tag); err != nil {
			return fmt.Errorf("tag: %w", err)
		}
		if err := os.Remove(auth); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	pg, err := h.container(ctx, "postgres", s.origin.PG)
	if err != nil {
		return err
	}
	return h.dropReader(ctx, pg, spec.Reader, marker)
}

// tagged is card_supervisor.tagged(): the marker an earlier run left, or "" when it left nothing.
func (s *Supervisor) tagged() (string, error) {
	auth, feed := s.h.path(s.spec.Auth), s.h.path(s.spec.Feed)
	if !exists(auth) {
		return "", require(!exists(feed), "orphan feed")
	}
	tag := filepath.Join(auth, "approval")
	st, err := os.Stat(tag)
	if err != nil || !st.Mode().IsRegular() || !s.h.root(tag) {
		return "", errors.New("approval tag")
	}
	text, err := os.ReadFile(tag)
	if err != nil || !cardMarker.MatchString(string(text)) {
		return "", errors.New("approval tag")
	}
	return string(text), nil
}

// cleanupCard is card_supervisor.cleanup(): the login goes before the tag.
func (s *Supervisor) cleanupCard(ctx context.Context, marker string) error {
	h, spec := s.h, s.spec
	if again, err := s.tagged(); err != nil || again != marker {
		return errors.New("approval tag")
	}
	auth := h.path(spec.Auth)
	if err := s.removeFile(filepath.Join(auth, "grant.json")); err != nil {
		return err
	}
	if err := s.stopContainer(ctx, s.spec.Name, marker); err != nil {
		return err
	}
	if err := s.removeSocket(0, spec.UID); err != nil {
		return err
	}
	if feed := h.path(spec.Feed); exists(feed) {
		if err := os.Remove(feed); err != nil {
			return fmt.Errorf("feed: %w", err)
		}
	}
	pg, err := h.container(ctx, "postgres", s.origin.PG)
	if err != nil {
		return err
	}
	if err := h.dropReader(ctx, pg, spec.Reader, marker); err != nil {
		return err
	}
	if err := s.removeFile(filepath.Join(auth, "binding.json")); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(auth, "approval")); err != nil {
		return fmt.Errorf("tag: %w", err)
	}
	return os.Remove(auth)
}

func (s *Supervisor) status(state, image, reason string) {
	writeStatus(s.h, s.spec.Kind, state, image, reason)
}

// writeStatus records the state for the health check: no approval or database data, only the
// state, the api image and a fixed reason.
func writeStatus(h *Host, kind, state, image, reason string) {
	dir := h.path(statusDir)
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	text, _ := pyDumps(map[string]any{
		"state": state, "image": image, "reason": reason, "since": json.Number(fmt.Sprint(h.Now().Unix())),
	}, ", ", ": ")
	tmp := filepath.Join(dir, "."+kind)
	if os.WriteFile(tmp, []byte(text), 0o644) == nil {
		os.Rename(tmp, filepath.Join(dir, kind+".json")) //nolint:errcheck
	}
}
