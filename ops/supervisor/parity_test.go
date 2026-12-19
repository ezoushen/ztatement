package main

// Parity with the Python supervisors: the same fake host and fake docker, one start and one stop
// each, and the docker calls (arguments and stdin), the files handed to the provider, their
// modes and the chown calls compared.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// python returns ZS_PYTHON or the repository's interpreter. Without one the parity tests skip,
// unless ZS_REQUIRE_PYTHON is set (tests/check.sh sets it).
func python(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("ZS_PYTHON"); p != "" {
		return p
	}
	if p, err := filepath.Abs("../../.venv/bin/python"); err == nil {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("python3"); err == nil {
		return p
	}
	if os.Getenv("ZS_REQUIRE_PYTHON") != "" {
		t.Fatal("no Python for the parity tests")
	}
	t.Skip("no Python for the parity tests")
	return ""
}

// direct adds a direct-observation record, made with the Go digests under the console digests r.
// Python's direct_start accepts it only if those digests equal site_console's.
func (f *fixture) direct(t *testing.T, r *Review) {
	t.Helper()
	data, _, err := f.host(nil).load(spaceOrigin.Approved)
	if err != nil {
		t.Fatal(err)
	}
	value := map[string]any{"client": "client-1"}
	for k, v := range data["grant"].(map[string]any) {
		if k != "wrappedKey" {
			value[k] = v
		}
	}
	value["validFrom"] = json.Number("200")
	digest, err := reviewDigest(r, value)
	if err != nil {
		t.Fatal(err)
	}
	request, err := directRequest(map[string]any{"request": digest, "expiresAt": value["expiresAt"]}, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	text, err := pyDumps(map[string]any{
		"purpose": "direct-bot-observation-v1", "parent": approvalID, "review": value,
		"validFrom": json.Number("300"), "request": request,
	}, ", ", ": ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, f.path("/var/lib/ztatement-site/standing/direct"), []byte(text), 0o600)
}

func normalize(calls []call, root string) []call {
	out := make([]call, len(calls))
	for i, c := range calls {
		n := call{Stdin: c.Stdin, Modes: c.Modes}
		for _, a := range c.Argv {
			// The Python paths are moved under the fake root, its mount targets with them.
			a = strings.ReplaceAll(a, "dst="+root, "dst=")
			n.Argv = append(n.Argv, strings.ReplaceAll(a, root, "<root>"))
		}
		if c.Files != nil {
			n.Files = map[string]string{}
			for name, text := range c.Files {
				// JSON files compare as values: Go writes sorted keys, Python keeps file order.
				if v, err := decode([]byte(text)); err == nil && strings.HasSuffix(name, ".json") {
					text, _ = pyDumps(v, ", ", ": ")
				}
				n.Files[name] = text
			}
		}
		out[i] = n
	}
	return out
}

func TestPythonParity(t *testing.T) {
	py := python(t)
	for _, tc := range []struct {
		name, kind string
		direct     bool
	}{{"space", "space", false}, {"space-direct", "space", true}, {"card", "card", false}} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newFixture(t, tc.kind, false)
			gf := newFixture(t, tc.kind, false)
			if tc.direct {
				r := &Review{Site: reviewSite, Manifest: reviewMan, Image: apiImage}
				pf.direct(t, r)
				gf.direct(t, r)
			}
			args := []string{tc.kind, pf.root, apiImage, pgImage, reviewSite, reviewMan,
				hex.EncodeToString(secretBytes), hex.EncodeToString(saltBytes), fmt.Sprint(nowUnix)}
			// The Space source unit's ExecStartPre and ExecStopPost chowns, now in the supervisor.
			var handover []string
			if tc.kind == "space" {
				handover = []string{
					"/run/ztatement -1 61234", "/run/ztatement/space-provider.sock -1 61234",
					"/run/ztatement -1 59001", "/run/ztatement/space-provider.sock -1 59001",
				}
			}
			checkParity(t, py, tc.kind, tc.direct, pf, gf, args, handover)
		})
	}
}

// checkParity runs testdata/transcript.py with args on pf and one Go cycle on gf, and compares
// the docker calls, the grant, the chowns and what is left behind.
func checkParity(t *testing.T, py, kind string, direct bool, pf, gf *fixture, args, handoverWant []string) *Supervisor {
	t.Helper()
	cmd := exec.Command(py, append([]string{"-IB", "testdata/transcript.py"}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		calls := pf.calls()
		if len(calls) > 2 {
			calls = calls[len(calls)-2:]
		}
		t.Fatalf("python: %v\n%s\nlast docker calls: %+v", err, stderr.String(), calls)
	}
	var pyResult struct{ Chown []string }
	if err := json.Unmarshal(out, &pyResult); err != nil {
		t.Fatal(err)
	}

	var log syncBuffer
	s, err := newSupervisor(gf.host(&log), kind)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cycle(context.Background()); err == nil || err.Error() != "origin stopped" {
		t.Fatalf("go cycle: %v", err)
	}

	pc, gc := normalize(pf.calls(), pf.root), normalize(gf.calls(), gf.root)
	if len(pc) < 10 || !reflect.DeepEqual(pc, gc) {
		a, _ := json.MarshalIndent(pc, "", " ")
		b, _ := json.MarshalIndent(gc, "", " ")
		t.Fatalf("docker calls differ\npython: %s\ngo: %s", a, b)
	}
	// The grant really holds what the approval holds, and only the key order differs.
	for _, c := range gf.runs(s.spec.Name) {
		if direct && !strings.Contains(c.Files["grant.json"], `"directFrom": 300`) {
			t.Fatalf("no direct start in %s", c.Files["grant.json"])
		}
	}
	var gochown, handover []string
	for _, c := range gf.chownLog() {
		if strings.Contains(c, " -1 ") {
			handover = append(handover, c)
		} else {
			gochown = append(gochown, c)
		}
	}
	if !reflect.DeepEqual(pyResult.Chown, gochown) {
		t.Fatalf("chown differs\npython: %q\ngo: %q", pyResult.Chown, gochown)
	}
	if !reflect.DeepEqual(handover, handoverWant) {
		t.Fatalf("hand-over chowns %q", handover)
	}
	for _, p := range []string{s.spec.Auth, s.spec.Feed} {
		if _, err := os.Lstat(gf.path(p)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", p)
		}
	}
	if _, err := os.Stat(filepath.Join(gf.state, "role")); !os.IsNotExist(err) {
		t.Fatal("reader login left behind")
	}
	return s
}

// TestPythonDigests checks the console digests on values with non-ASCII text and nesting.
func TestPythonDigests(t *testing.T) {
	py := python(t)
	value := map[string]any{"b": json.Number("1"), "a": "\u00e9\U0001F600\n\"", "c": []any{nil, true, map[string]any{"z": "y"}}}
	r := &Review{Site: reviewSite, Manifest: reviewMan, Image: apiImage}
	digest, err := reviewDigest(r, value)
	if err != nil {
		t.Fatal(err)
	}
	request, err := directRequest(map[string]any{"request": digest, "expiresAt": json.Number(fmt.Sprint(UNTIL_REVOKED))}, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := pyDumps(value, ", ", ": ")
	if err != nil {
		t.Fatal(err)
	}
	script := `import json, sys
sys.path.insert(0, "../..")
from ops import site_console as c
c.SITE, c.MANIFEST, c.IMAGE = sys.argv[1:4]
value = json.loads(sys.argv[4])
d = c.review_digest(value)
print(d)
print(c.direct_review({"request": d, "expiresAt": c.UNTIL_REVOKED}, sys.argv[5])["request"])
print(json.dumps(value, sort_keys=True))`
	src, _ := pyDumps(value, ",", ":")
	out, err := exec.Command(py, "-IB", "-c", script, reviewSite, reviewMan, apiImage, src, approvalID).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(string(out)), "\n"); !reflect.DeepEqual(got, []string{digest, request, grant}) {
		t.Fatalf("python %q, go %q", got, []string{digest, request, grant})
	}
}
