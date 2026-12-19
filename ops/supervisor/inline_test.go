package main

// Inline-profile Space releases: a release built with its site profile written into its code
// instead of ops/site.json. A synthetic one is made here from the repository's files with the
// same edits such a build makes. ZS_INLINE_RELEASE may name a real one (a local copy that never
// enters the repository) for the same parity run.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var consoleImage = "sha256:" + strings.Repeat("d4", 32)

// inlineValues are the constants an inline-profile release carries.
type inlineValues struct {
	Host, Space, Audience, Member, Console, API, PG, Site, Manifest string
	UID, GID                                                        int
}

func replaceOnce(t *testing.T, src, old, repl string) string {
	t.Helper()
	if strings.Count(src, old) != 1 {
		t.Fatalf("expected exactly one %q", old)
	}
	return strings.Replace(src, old, repl, 1)
}

// syntheticInline makes an inline-profile release from the repository's supervisor files: the
// profile, digests and ids as constants, account_match.sql filled in, and flat imports.
func syntheticInline(t *testing.T) (map[string][]byte, inlineValues) {
	t.Helper()
	var p struct{ Space, Audience, Origin string }
	if err := json.Unmarshal(repoFile(t, "ops/site.json"), &p); err != nil {
		t.Fatal(err)
	}
	v := inlineValues{
		Host: "source-example", Space: p.Space, Audience: p.Audience, Console: consoleImage,
		API: apiImage, PG: pgImage, Site: reviewSite, Manifest: reviewMan, UID: 57000, GID: 57001,
	}
	sql := strings.ReplaceAll(string(repoFile(t, "ops/account_match.sql")), "@ORIGIN@", p.Origin)
	sql = strings.ReplaceAll(sql, "@SPACE@", p.Space)
	v.Member = sha(sql)
	zero40, zero64 := strings.Repeat("0", 40), strings.Repeat("0", 64)

	console := string(repoFile(t, "ops/site_console.py"))
	console = replaceOnce(t, console, `SITE = "`+zero40+`"`, `SITE = "`+v.Site+`"`)
	console = replaceOnce(t, console, `MANIFEST = "`+zero64+`"`, `MANIFEST = "`+v.Manifest+`"`)
	console = replaceOnce(t, console, `IMAGE = "sha256:`+zero64+`"`, `IMAGE = "`+v.Console+`"`)
	from, to := strings.Index(console, "PROFILE = json.loads("), strings.Index(console, "PREVIEW = ")
	if from < 0 || to < from {
		t.Fatal("no profile block in the console")
	}
	console = console[:from] + fmt.Sprintf("SPACE = %q\nAUDIENCE = %q\nMEMBER = %q\n", v.Space, v.Audience, v.Member) + console[to:]
	console = replaceOnce(t, console, `PROFILE["sourceHost"]`, strconv.Quote(v.Host))
	console = replaceOnce(t, console, `PROFILE["composeSha256"]`, strconv.Quote(zero64))

	origin := string(repoFile(t, "ops/standing_origin.py"))
	origin = replaceOnce(t, origin, "if __name__ == \"__main__\":\n    sys.path.insert(0, str(root))\n\nfrom ops.site_console import (",
		"sys.path.insert(0, str(root / \"ops\"))\nfrom site_console import (")
	origin = replaceOnce(t, origin, "    PROFILE,\n", "")
	origin = replaceOnce(t, origin, `PG = "sha256:`+zero64+`"`, `PG = "`+v.PG+`"`)
	origin = replaceOnce(t, origin, "UID, GID = 59000, 59001", fmt.Sprintf("UID, GID = %d, %d", v.UID, v.GID))
	origin = replaceOnce(t, origin, `    container("api", IMAGE)`, `    container("api", "`+v.API+`")`)
	origin = replaceOnce(t, origin, `PROFILE["sourceHost"]`, strconv.Quote(v.Host))
	for name, src := range map[string]string{"console": console, "origin": origin} {
		if strings.Contains(src, "PROFILE") || strings.Contains(src, "site.json") {
			t.Fatalf("the synthetic %s still reads the site profile", name)
		}
	}
	return map[string][]byte{
		"ops/site_console.py": []byte(console), "ops/standing_origin.py": []byte(origin),
		"ops/account_match.sql": []byte(sql),
	}, v
}

// realInline reads the release at ZS_INLINE_RELEASE, its constants read by Python itself.
func realInline(t *testing.T, py, dir string) (map[string][]byte, inlineValues) {
	t.Helper()
	files := map[string][]byte{}
	for _, name := range []string{"ops/site_console.py", "ops/standing_origin.py", "ops/account_match.sql"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	script := `import json, re, sys
sys.path.insert(0, sys.argv[1] + "/ops")
import site_console as c, standing_origin as o
src = open(sys.argv[1] + "/ops/standing_origin.py").read()
(api,) = re.findall(r'container\("api", "(sha256:[0-9a-f]{64})"\)', src)
(host,) = re.findall(r'nodename\.split\("\."\)\[0\] != "([^"]+)"', src)
print(json.dumps(dict(Host=host, Space=c.SPACE, Audience=c.AUDIENCE, Member=c.MEMBER, Console=c.IMAGE,
    API=api, PG=o.PG, Site=c.SITE, Manifest=c.MANIFEST, UID=o.UID, GID=o.GID)))`
	out, err := exec.Command(py, "-IB", "-c", script, dir).Output()
	if err != nil {
		t.Fatalf("reading the release constants: %v", err)
	}
	var v inlineValues
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	return files, v
}

func inlineConfig(v inlineValues) map[string]any {
	return map[string]any{
		"follow": false,
		"space": map[string]any{
			"release": "/opt/ztatement/space-v1/" + spaceRev, "api": v.API, "pg": v.PG, "sourceGid": sourceGID,
			"review": map[string]any{"site": v.Site, "manifest": v.Manifest, "image": v.Console},
			"inline": map[string]any{
				"sourceHost": v.Host, "space": v.Space, "audience": v.Audience, "accountMatch": v.Member,
				"providerUid": v.UID, "providerGid": v.GID, "providerImage": v.Console,
			},
		},
	}
}

// newInlineFixture is a Space fixture whose release is the given inline-profile release.
func newInlineFixture(t *testing.T, files map[string][]byte, v inlineValues) *fixture {
	t.Helper()
	f := newFixture(t, "space", false)
	dir := f.path("/opt/ztatement/space-v1/" + spaceRev)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	release(t, dir, files)
	f.hostname, f.ids = v.Host+".example", [2]int{v.UID, v.GID}
	write(t, f.path(CONFIG), toJSON(t, inlineConfig(v)), 0o644)
	binding := map[string]any{
		"role": "source", "approval": approvalID, "revision": spaceRev,
		"store": map[string]any{"space": v.Space, "audience": v.Audience, "subject": "subject-1", "activatedAt": 100},
	}
	write(t, f.path("/etc/ztatement-space/binding.json"), toJSON(t, binding), 0o600)
	write(t, f.path(spaceOrigin.Approved), []byte(spaceApproved(v.Space, v.Audience)), 0o600)
	f.answer(func(a *answers) { a.APIImage, a.PGImage = v.API, v.PG })
	return f
}

func inlineArgs(f *fixture, v inlineValues) []string {
	return []string{"space-inline", f.root, v.Host, hex.EncodeToString(secretBytes), hex.EncodeToString(saltBytes), fmt.Sprint(nowUnix)}
}

func inlineHandover(v inlineValues) []string {
	return []string{
		fmt.Sprintf("/run/ztatement -1 %d", sourceGID), fmt.Sprintf("/run/ztatement/space-provider.sock -1 %d", sourceGID),
		fmt.Sprintf("/run/ztatement -1 %d", v.GID), fmt.Sprintf("/run/ztatement/space-provider.sock -1 %d", v.GID),
	}
}

// TestInlineParity runs a synthetic inline-profile release's own standing_origin.py and the Go
// supervisor configured for it against the same fake host, plain and with a direct approval.
func TestInlineParity(t *testing.T) {
	py := python(t)
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct=%v", direct), func(t *testing.T) {
			files, v := syntheticInline(t)
			pf, gf := newInlineFixture(t, files, v), newInlineFixture(t, files, v)
			if direct {
				r := &Review{Site: v.Site, Manifest: v.Manifest, Image: v.Console}
				pf.direct(t, r)
				gf.direct(t, r)
			}
			s := checkParity(t, py, "space", direct, pf, gf, inlineArgs(pf, v), inlineHandover(v))
			for _, c := range gf.runs(s.spec.Name) {
				if !slices.Contains(c.Argv, fmt.Sprintf("--user=%d:%d", v.UID, v.GID)) || c.Argv[len(c.Argv)-2] != v.Console {
					t.Fatalf("provider run %q", c.Argv)
				}
			}
		})
	}
}

// TestInlineParityReal is TestInlineParity for the inline-profile release at ZS_INLINE_RELEASE.
func TestInlineParityReal(t *testing.T) {
	dir := os.Getenv("ZS_INLINE_RELEASE")
	if dir == "" {
		t.Skip("ZS_INLINE_RELEASE names no release")
	}
	py := python(t)
	files, v := realInline(t, py, dir)
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct=%v", direct), func(t *testing.T) {
			pf, gf := newInlineFixture(t, files, v), newInlineFixture(t, files, v)
			if direct {
				r := &Review{Site: v.Site, Manifest: v.Manifest, Image: v.Console}
				pf.direct(t, r)
				gf.direct(t, r)
			}
			checkParity(t, py, "space", direct, pf, gf, inlineArgs(pf, v), inlineHandover(v))
		})
	}
}

// TestInlineRefusals: every inline value that is missing, malformed or different from the
// release's constant stops the supervisor before it touches the host.
func TestInlineRefusals(t *testing.T) {
	setInline := func(k string, val any) func(map[string]any, map[string][]byte) {
		return func(c map[string]any, _ map[string][]byte) {
			c["space"].(map[string]any)["inline"].(map[string]any)[k] = val
		}
	}
	setSpace := func(k string, val any) func(map[string]any, map[string][]byte) {
		return func(c map[string]any, _ map[string][]byte) { c["space"].(map[string]any)[k] = val }
	}
	setReview := func(k string, val any) func(map[string]any, map[string][]byte) {
		return func(c map[string]any, _ map[string][]byte) {
			c["space"].(map[string]any)["review"].(map[string]any)[k] = val
		}
	}
	editFile := func(name, old, repl string) func(map[string]any, map[string][]byte) {
		return func(_ map[string]any, files map[string][]byte) {
			files[name] = []byte(strings.Replace(string(files[name]), old, repl, 1))
		}
	}
	other64 := strings.Repeat("9", 64)
	for _, tc := range []struct {
		name   string
		change func(map[string]any, map[string][]byte)
		want   string
	}{
		// The config's own checks.
		{"no host", setInline("sourceHost", ""), "config inline"},
		{"bad host", setInline("sourceHost", "Source_Example"), "config inline"},
		{"bad space", setInline("space", "a space"), "config inline"},
		{"no audience", setInline("audience", ""), "config inline"},
		{"bad audience", setInline("audience", `urn:"x"`), "config inline"},
		{"bad account match", setInline("accountMatch", "abc"), "config inline"},
		{"zero uid", setInline("providerUid", 0), "config inline"},
		{"negative gid", setInline("providerGid", -1), "config inline"},
		{"huge uid", setInline("providerUid", 1<<31), "config inline"},
		{"tag image", setInline("providerImage", "rakazo:latest"), "config inline"},
		{"missing image", func(c map[string]any, _ map[string][]byte) {
			delete(c["space"].(map[string]any)["inline"].(map[string]any), "providerImage")
		}, "config inline"},
		{"unknown key", setInline("extra", 1), "unknown field"},
		{"source gid is provider uid", setSpace("sourceGid", 57000), "config sourceGid"},
		{"source gid is provider gid", setSpace("sourceGid", 57001), "config sourceGid"},
		{"follow", func(c map[string]any, _ map[string][]byte) {
			delete(c["space"].(map[string]any), "api")
			c["follow"] = true
			c["canary"] = map[string]any{"group": "group-1", "bot": "bot-1", "messageId": "message-1", "textSha256": other64}
		}, "config inline follow"},
		{"on the card", func(c map[string]any, _ map[string][]byte) {
			c["card"] = map[string]any{"release": "/opt/ztatement/card-v1/" + cardRev, "api": apiImage, "pg": pgImage,
				"inline": c["space"].(map[string]any)["inline"]}
		}, "config card"},

		// The config against the release.
		{"account match", setInline("accountMatch", other64), "account match differs"},
		{"space", setInline("space", "other-space"), "space differs"},
		{"audience", setInline("audience", "urn:other"), "audience differs"},
		{"provider image", setInline("providerImage", newImage), "provider image differs"},
		{"provider uid", setInline("providerUid", 57010), "provider uid differs"},
		{"provider gid", setInline("providerGid", 57011), "provider gid differs"},
		{"source host", setInline("sourceHost", "other-host"), "source host differs"},
		{"pg", setSpace("pg", newImage), "pg differs"},
		{"api", setSpace("api", newImage), "api differs"},
		{"review site", setReview("site", strings.Repeat("8", 40)), "review site differs"},
		{"review manifest", setReview("manifest", other64), "review manifest differs"},
		{"review image", setReview("image", apiImage), "review image differs"},

		// The release itself.
		{"site profile present", func(_ map[string]any, files map[string][]byte) {
			files["ops/site.json"] = repoFile(t, "ops/site.json")
		}, "the release has a site profile"},
		{"sql edited", editFile("ops/account_match.sql", "SELECT", "SELECT  "), "account match differs"},
		{"member edited", editFile("ops/site_console.py", `MEMBER = "`, `MEMBER = "0`), "MEMBER in site_console.py"},
		{"member differs", func(_ map[string]any, files map[string][]byte) {
			files["ops/site_console.py"] = regexp.MustCompile(`(?m)^MEMBER = "[a-f0-9]{64}"$`).
				ReplaceAll(files["ops/site_console.py"], []byte(`MEMBER = "`+other64+`"`))
		}, "member differs"},
		{"space twice", editFile("ops/site_console.py", "SPACE = ", "SPACE = \"x\"\nSPACE = "), "SPACE in site_console.py"},
		{"repository console", func(_ map[string]any, files map[string][]byte) {
			files["ops/site_console.py"] = repoFile(t, "ops/site_console.py")
		}, "in site_console.py"},
		{"repository origin", func(_ map[string]any, files map[string][]byte) {
			files["ops/standing_origin.py"] = repoFile(t, "ops/standing_origin.py")
		}, "in standing_origin.py"},
		{"ids edited", editFile("ops/standing_origin.py", "UID, GID = 57000, 57001", "UID, GID = 57000, 57001  # x"), "IDS in standing_origin.py"},
		{"api from the console", editFile("ops/standing_origin.py", `    container("api", "`+apiImage+`")`, `    container("api", IMAGE)`), "API in standing_origin.py"},
		{"no console", func(_ map[string]any, files map[string][]byte) { delete(files, "ops/site_console.py") }, "no such file"},
		{"no sql", func(_ map[string]any, files map[string][]byte) { delete(files, "ops/account_match.sql") }, "account match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files, v := syntheticInline(t)
			f := newInlineFixture(t, files, v)
			cfg := inlineConfig(v)
			tc.change(cfg, files)
			dir := f.path("/opt/ztatement/space-v1/" + spaceRev)
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			release(t, dir, files)
			write(t, f.path(CONFIG), toJSON(t, cfg), 0o644)
			_, err := newSupervisor(f.host(nil), "space")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if len(f.calls()) != 0 {
				t.Fatal("docker was called")
			}
		})
	}
}

// TestInlineNeedsConfig: without the inline block the release has no site profile and is refused,
// and the repository's release with an inline block is refused too.
func TestInlineNeedsConfig(t *testing.T) {
	files, v := syntheticInline(t)
	f := newInlineFixture(t, files, v)
	cfg := inlineConfig(v)
	delete(cfg["space"].(map[string]any), "inline")
	cfg["space"].(map[string]any)["sourceGid"] = sourceGID
	write(t, f.path(CONFIG), toJSON(t, cfg), 0o644)
	if _, err := newSupervisor(f.host(nil), "space"); err == nil || !strings.Contains(err.Error(), "site profile") {
		t.Fatalf("got %v", err)
	}

	g := newFixture(t, "space", false)
	cfg = inlineConfig(v)
	write(t, g.path(CONFIG), toJSON(t, cfg), 0o644)
	if _, err := newSupervisor(g.host(nil), "space"); err == nil || !strings.Contains(err.Error(), "the release has a site profile") {
		t.Fatalf("got %v", err)
	}
}
