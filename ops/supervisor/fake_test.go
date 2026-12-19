package main

// The test harness: a fake host root, and testdata/fakedocker as the docker CLI, so the Go
// supervisor and the Python supervisors (parity_test.go) run against the same fake.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDockerBin is testdata/fakedocker, built once without the race detector: a race build
// takes about a second to start, and a supervisor cycle makes some twenty docker calls.
var fakeDockerBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fakedocker")
	if err != nil {
		panic(err)
	}
	fakeDockerBin = filepath.Join(dir, "docker")
	build := exec.Command("go", "build", "-o", fakeDockerBin, "./testdata/fakedocker")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

const (
	apiImage   = "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	newImage   = "sha256:" + "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	pgImage    = "sha256:" + "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
	reviewSite = "1111111111111111111111111111111111111111"
	reviewMan  = "2222222222222222222222222222222222222222222222222222222222222222"
	spaceRev   = "3333333333333333333333333333333333333333"
	cardRev    = "4444444444444444444444444444444444444444"
	approvalID = "5555555555555555555555555555555555555555555555555555555555555555"
	cardReq    = "6666666666666666666666666666666666666666666666666666666666666666"
	readerKey  = "7777777777777777777777777777777777777777777777777777777777777777"
	sourceGID  = 61234
	cardGID    = 995
	nowUnix    = 1766000000
)

// The bytes the fake random source gives: the reader password's 32 bytes, then the salt's 16.
var secretBytes = bytes.Repeat([]byte{0x5a}, 32)
var saltBytes = bytes.Repeat([]byte{0x0f}, 16)

// answers is what the fake docker replies. The tests may rewrite it while a supervisor runs.
type answers struct {
	API             []string `json:"api"`
	APIImage        string   `json:"apiImage"`
	APIHealth       string   `json:"apiHealth"`
	PGImage         string   `json:"pgImage"`
	Networks        string   `json:"networks"`
	Driver          string   `json:"driver"`
	Database        string   `json:"database"`
	Canary          string   `json:"canary"`
	CanaryExit      int      `json:"canaryExit"`
	CanaryLife      string   `json:"canaryLife,omitempty"`
	Ready           string   `json:"ready"`
	ProviderLife    string   `json:"providerLife"`
	EditBeforeReady []string `json:"editBeforeReady,omitempty"`
	ReadyDelay      string   `json:"readyDelay,omitempty"`
}

func defaultAnswers() answers {
	return answers{
		API: []string{"api1"}, APIImage: apiImage, APIHealth: "healthy", PGImage: pgImage,
		Networks: `{"rakazo_default":{"IPAddress":"172.18.0.5"}}`, Driver: "bridge", Database: "rakazo",
		Canary: "match\n", Ready: "ready\n", ProviderLife: "400ms",
	}
}

type call struct {
	Argv  []string          `json:"argv"`
	Stdin string            `json:"stdin,omitempty"`
	Files map[string]string `json:"files,omitempty"` // the auth directory as the provider sees it
	Modes map[string]string `json:"modes,omitempty"`
}

func flagValue(argv []string, name string) string {
	for i := range argv[:len(argv)-1] {
		if argv[i] == name {
			return argv[i+1]
		}
	}
	return ""
}

// mount returns the host side of the bind mount at dst.
func mount(argv []string, dst string) string {
	for i := range argv[:len(argv)-1] {
		if argv[i] != "--mount" {
			continue
		}
		var src, to string
		for _, part := range strings.Split(argv[i+1], ",") {
			if v, ok := strings.CutPrefix(part, "src="); ok {
				src = v
			}
			if v, ok := strings.CutPrefix(part, "dst="); ok {
				to = v
			}
		}
		// The Python supervisors' mount targets carry the fake root too.
		if to == dst || strings.HasSuffix(to, dst) && strings.HasPrefix(src, strings.TrimSuffix(to, dst)) {
			return src
		}
	}
	return ""
}

// fixture is a fake host: a root directory with the releases, approvals and account files.
type fixture struct {
	t     *testing.T
	root  string
	state string
	kind  string
	// The host name the fake host reports, and the provider ids its sockets belong to.
	hostname string
	ids      [2]int

	mu     sync.Mutex
	owners map[string][2]int
	chowns []string
}

func repoFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func release(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	var lines []string
	for name, data := range files {
		write(t, filepath.Join(dir, name), data, 0o644)
		lines = append(lines, sha(string(data))+"  "+name)
	}
	write(t, filepath.Join(dir, "MANIFEST"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The approved grant, keys deliberately not sorted: Python keeps file order, Go sorts.
func spaceApproved(space, audience string) string {
	return fmt.Sprintf(`{"request": %q, "readerKey": %q, "grant": {"space": %q, "subject": "subject-1", `+
		`"audience": %q, "reader": "ztatement_reader", "purpose": "group-observation", "validFrom": 100, `+
		`"expiresAt": %d, "wrappedKey": "wrapped-\u00e9"}}`, approvalID, readerKey, space, audience, UNTIL_REVOKED)
}

func cardApproved(space, audience string) string {
	return fmt.Sprintf(`{"request": %q, "readerKey": %q, "grant": {"space": %q, "subject": "subject-1", `+
		`"audience": %q, "reader": "ztatement_card_reader", "purpose": "card-authorization", "validFrom": 100, `+
		`"expiresAt": %d}}`, cardReq, readerKey, space, audience, UNTIL_REVOKED)
}

func newFixture(t *testing.T, kind string, follow bool) *fixture {
	t.Helper()
	// Short and without symbolic links: the provider socket path must fit in sun_path (104 bytes
	// on macOS, whose per-user TMPDIR is long).
	base := ""
	if len(os.TempDir()) > 40 {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "zs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, root: root, state: filepath.Join(root, "state"), kind: kind, owners: map[string][2]int{},
		hostname: "source-example.example", ids: [2]int{spaceOrigin.UID, spaceOrigin.GID}}
	if kind == "card" {
		f.ids = [2]int{cardOrigin.UID, cardOrigin.GID}
	}
	site := repoFile(t, "ops/site.json")
	var p struct{ Space, Audience string }
	if err := json.Unmarshal(site, &p); err != nil {
		t.Fatal(err)
	}
	release(t, filepath.Join(root, "opt/ztatement/space-v1", spaceRev),
		map[string][]byte{"ops/site.json": site, "ops/account_match.sql": repoFile(t, "ops/account_match.sql")})
	release(t, filepath.Join(root, "opt/ztatement/card-v1", cardRev), map[string][]byte{"ops/site.json": site})

	cfg := map[string]any{
		"follow": follow,
		"space": map[string]any{
			"release": "/opt/ztatement/space-v1/" + spaceRev, "pg": pgImage, "sourceGid": sourceGID,
			"review": map[string]any{"site": reviewSite, "manifest": reviewMan, "image": apiImage},
		},
		"card": map[string]any{"release": "/opt/ztatement/card-v1/" + cardRev, "pg": pgImage},
	}
	if follow {
		cfg["canary"] = map[string]any{"group": "group-1", "bot": "bot-1", "messageId": "message-1", "textSha256": strings.Repeat("e", 64)}
	} else {
		cfg["space"].(map[string]any)["api"] = apiImage
		cfg["card"].(map[string]any)["api"] = apiImage
	}
	write(t, f.path(CONFIG), toJSON(t, cfg), 0o644)

	binding := map[string]any{
		"role": "source", "approval": approvalID, "revision": spaceRev,
		"store": map[string]any{"space": p.Space, "audience": p.Audience, "subject": "subject-1", "activatedAt": 100},
	}
	write(t, f.path("/etc/ztatement-space/binding.json"), toJSON(t, binding), 0o600)
	write(t, f.path(spaceOrigin.Approved), []byte(spaceApproved(p.Space, p.Audience)), 0o600)
	write(t, f.path(cardOrigin.Approved), []byte(cardApproved(p.Space, p.Audience)), 0o600)
	source := map[string]any{"reader": map[string]any{"scope": map[string]any{
		"space": p.Space, "group": nil, "thread": "thread-1", "subject": "subject-1", "bot": "bot_1",
	}}}
	write(t, f.path("/etc/ztatement-card/source.json"), toJSON(t, source), 0o640)
	write(t, f.path(PASSWD), []byte("root:x:0:0:root:/root:/bin/sh\nztatement-card-source:x:995:995::/:/usr/sbin/nologin\n"), 0o644)
	write(t, f.path(GROUP), []byte("root:x:0:\nztatement-card-source:x:995:\n"), 0o644)
	if err := os.MkdirAll(f.path("/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The fake docker, told where its state lives.
	write(t, f.path("/bin/docker"), []byte(fmt.Sprintf("#!/bin/sh\nZS_FAKE_DOCKER=%s exec %s \"$@\"\n", f.state, fakeDockerBin)), 0o755)
	write(t, f.path("/bin/getent"), []byte("#!/bin/sh\nexit 2\n"), 0o755)
	f.answer(func(*answers) {})
	return f
}

func (f *fixture) path(p string) string { return filepath.Join(f.root, p) }

// answer rewrites the fake docker's replies atomically.
func (f *fixture) answer(change func(*answers)) {
	f.t.Helper()
	a := defaultAnswers()
	if raw, err := os.ReadFile(filepath.Join(f.state, "answers.json")); err == nil {
		if err := json.Unmarshal(raw, &a); err != nil {
			f.t.Fatal(err)
		}
	}
	change(&a)
	write(f.t, filepath.Join(f.state, ".answers"), toJSON(f.t, a), 0o600)
	if err := os.Rename(filepath.Join(f.state, ".answers"), filepath.Join(f.state, "answers.json")); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) calls() []call {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.state, "log.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	var out []call
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var c call
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// runs is the `docker run` calls, by container name.
func (f *fixture) runs(name string) []call {
	var out []call
	for _, c := range f.calls() {
		if len(c.Argv) > 0 && c.Argv[0] == "run" && flagValue(c.Argv, "--name") == name {
			out = append(out, c)
		}
	}
	return out
}

// host is the Host for this fixture: root ownership by default, provider sockets owned by the
// provider's ids, and every chown recorded.
func (f *fixture) host(out io.Writer) *Host {
	return &Host{
		Root:   f.root,
		Docker: f.path("/bin/docker"),
		Chown: func(p string, uid, gid int) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			rel := strings.TrimPrefix(p, f.root)
			f.chowns = append(f.chowns, fmt.Sprintf("%s %d %d", rel, uid, gid))
			old := f.owners[rel]
			if _, ok := f.owners[rel]; !ok {
				old = f.defaultOwner(p)
			}
			if uid == -1 {
				uid = old[0]
			}
			if gid == -1 {
				gid = old[1]
			}
			f.owners[rel] = [2]int{uid, gid}
			return nil
		},
		Owner: func(p string) (int, int, error) {
			if _, err := os.Lstat(p); err != nil {
				return 0, 0, err
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if o, ok := f.owners[strings.TrimPrefix(p, f.root)]; ok {
				return o[0], o[1], nil
			}
			o := f.defaultOwner(p)
			return o[0], o[1], nil
		},
		Euid:     func() int { return 0 },
		Random:   &repeat{data: append(append([]byte{}, secretBytes...), saltBytes...)},
		Hostname: func() (string, error) { return f.hostname, nil },
		Getenv: func(k string) string {
			return map[string]string{"PATH": "/usr/bin:/bin"}[k]
		},
		Now:   func() time.Time { return time.Unix(nowUnix, 0) },
		Sleep: func(ctx context.Context, d time.Duration) error { return sleep(ctx, time.Millisecond) },
		Out:   out,
	}
}

func (f *fixture) defaultOwner(p string) [2]int {
	if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSocket != 0 {
		return f.ids
	}
	return [2]int{0, 0}
}

func (f *fixture) chownLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.chowns...)
}

// repeat gives the same bytes again for every reader login: the password, then the salt.
type repeat struct {
	mu   sync.Mutex
	data []byte
	at   int
}

func (r *repeat) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		p[i] = r.data[r.at]
		r.at = (r.at + 1) % len(r.data)
	}
	return len(p), nil
}

// syncBuffer is an io.Writer safe for the supervisor and the test to share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
