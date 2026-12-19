package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPyDumps(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{`{"b": 1, "a": "\u00e9\ud83d\ude00\n\"\\\u0001\u007f"}`, `{"a": "\u00e9\ud83d\ude00\n\"\\\u0001\u007f", "b": 1}`},
		{`[null, true, false, -3, {"z": [], "y": {}}]`, `[null, true, false, -3, {"y": {}, "z": []}]`},
		{`{"\u00e9": 1, "e": 2, "E": 3}`, `{"E": 3, "e": 2, "\u00e9": 1}`},
	} {
		v, err := decode([]byte(tc.in))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := pyDumps(v, ", ", ": "); err != nil || got != tc.want {
			t.Fatalf("%s: %s %v", tc.in, got, err)
		}
	}
	for _, bad := range []string{`1.5`, `1e3`, `{"a": 1} {}`, `{"a": 1}x`} {
		v, err := decode([]byte(bad))
		if err == nil {
			_, err = pyDumps(v, ",", ":")
		}
		if err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	if got, _ := pyDumps(ordered{{"reader", "r"}, {"key", "k"}}, ", ", ": "); got != `{"reader": "r", "key": "k"}` {
		t.Fatal(got)
	}
}

func validConfig(follow bool) *Config {
	c := &Config{
		Space: &Origin{
			Release: "/opt/ztatement/space-v1/" + spaceRev, PG: pgImage, SourceGID: sourceGID,
			Review: &Review{Site: reviewSite, Manifest: reviewMan, Image: apiImage},
		},
		Card:   &Origin{Release: "/opt/ztatement/card-v1/" + cardRev, PG: pgImage},
		Follow: follow,
	}
	if follow {
		c.Canary = &Canary{Group: "g", Bot: "b", MessageID: "m", TextSha256: strings.Repeat("e", 64)}
	} else {
		c.Space.API, c.Card.API = apiImage, apiImage
	}
	return c
}

func TestConfigValidate(t *testing.T) {
	for _, follow := range []bool{false, true} {
		if err := validConfig(follow).validate(); err != nil {
			t.Fatalf("follow=%v: %v", follow, err)
		}
	}
	for name, change := range map[string]func(*Config){
		"no origin":          func(c *Config) { c.Space, c.Card = nil, nil },
		"release kind":       func(c *Config) { c.Card.Release = "/opt/ztatement/space-v1/" + cardRev },
		"release revision":   func(c *Config) { c.Space.Release = "/opt/ztatement/space-v1/main" },
		"release traversal":  func(c *Config) { c.Space.Release = "/opt/ztatement/space-v1/../x/" + spaceRev },
		"pg tag":             func(c *Config) { c.Space.PG = "postgres:16" },
		"pinned without api": func(c *Config) { c.Card.API = "" },
		"api tag":            func(c *Config) { c.Space.API = "rakazo-api:latest" },
		"follow with api": func(c *Config) {
			c.Follow, c.Canary = true, &Canary{Group: "g", Bot: "b", MessageID: "m", TextSha256: strings.Repeat("e", 64)}
		},
		"no review":          func(c *Config) { c.Space.Review = nil },
		"review image":       func(c *Config) { c.Space.Review.Image = "x" },
		"source gid":         func(c *Config) { c.Space.SourceGID = 0 },
		"provider gid":       func(c *Config) { c.Space.SourceGID = 59001 },
		"card review":        func(c *Config) { c.Card.Review = c.Space.Review },
		"card gid":           func(c *Config) { c.Card.SourceGID = 7 },
		"canary when pinned": func(c *Config) { c.Canary = &Canary{} },
	} {
		c := validConfig(false)
		change(c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, change := range map[string]func(*Config){
		"follow without space": func(c *Config) { c.Space = nil },
		"canary text":          func(c *Config) { c.Canary.TextSha256 = "E" + strings.Repeat("e", 63) },
		"canary id":            func(c *Config) { c.Canary.MessageID = "a b" },
		"no canary":            func(c *Config) { c.Canary = nil },
	} {
		c := validConfig(true)
		change(c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConfigFile(t *testing.T) {
	f := newFixture(t, "space", false)
	h := f.host(nil)
	if _, err := h.config(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.path(CONFIG))
	for name, prep := range map[string]func(){
		"group writable": func() { os.Chmod(f.path(CONFIG), 0o664) },
		"unknown field":  func() { write(t, f.path(CONFIG), []byte(strings.Replace(string(raw), `{`, `{"extra":1,`, 1)), 0o644) },
		"trailing":       func() { write(t, f.path(CONFIG), append(append([]byte{}, raw...), []byte(" {}")...), 0o644) },
		"trailing brace": func() { write(t, f.path(CONFIG), append(append([]byte{}, raw...), '}'), 0o644) },
		"trailing ]":     func() { write(t, f.path(CONFIG), append(append([]byte{}, raw...), ']'), 0o644) },
		"symlink": func() {
			os.Rename(f.path(CONFIG), f.path(CONFIG)+".real")
			os.Symlink(f.path(CONFIG)+".real", f.path(CONFIG))
		},
	} {
		prep()
		if _, err := h.config(); err == nil {
			t.Errorf("%s accepted", name)
		}
		os.Remove(f.path(CONFIG))
		os.Remove(f.path(CONFIG) + ".real")
		write(t, f.path(CONFIG), raw, 0o644)
	}
}

func TestLoad(t *testing.T) {
	f := newFixture(t, "space", false)
	h := f.host(nil)
	p := spaceOrigin.Approved
	if _, _, err := h.load(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.path(p))
	for name, prep := range map[string]func(){
		"0640":     func() { os.Chmod(f.path(p), 0o640) },
		"0400":     func() { os.Chmod(f.path(p), 0o400) },
		"empty":    func() { write(t, f.path(p), nil, 0o600) },
		"large":    func() { write(t, f.path(p), []byte(`"`+strings.Repeat("a", 8192)+`"`), 0o600) },
		"linked":   func() { os.Link(f.path(p), f.path(p)+".2") },
		"not root": func() { f.owners[p] = [2]int{1000, 1000} },
		"array":    func() { write(t, f.path(p), []byte(`[1]`), 0o600) },
	} {
		prep()
		if _, _, err := h.load(p); err == nil {
			t.Errorf("%s accepted", name)
		}
		delete(f.owners, p)
		os.Remove(f.path(p) + ".2")
		os.Remove(f.path(p))
		write(t, f.path(p), raw, 0o600)
	}
}

func TestManifest(t *testing.T) {
	dir := t.TempDir()
	release(t, dir, map[string][]byte{"ops/a.py": []byte("a"), "b": []byte("b")})
	if err := manifest(dir); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(filepath.Join(dir, "MANIFEST"))
	for name, text := range map[string]string{
		"changed":   strings.Replace(string(good), sha("a"), sha("x"), 1),
		"malformed": string(good) + "not a line\n",
		"absolute":  sha("a") + "  /etc/passwd\n",
		"parent":    sha("a") + "  ../a\n",
		"empty":     "",
		"one space": sha("b") + " b\n",
	} {
		write(t, filepath.Join(dir, "MANIFEST"), []byte(text), 0o644)
		if manifest(dir) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func spaceGrant(p *Profile) map[string]any {
	return map[string]any{
		"space": p.Space, "subject": "subject-1", "audience": p.Audience, "reader": "ztatement_reader",
		"purpose": "group-observation", "validFrom": json.Number("100"),
		"expiresAt": json.Number("253402300799"), "wrappedKey": "w",
	}
}

func TestAuthorizeSpace(t *testing.T) {
	p := &Profile{Space: "space-1", Audience: "aud-1"}
	config := func() map[string]any {
		return map[string]any{"approval": approvalID, "store": map[string]any{
			"space": "space-1", "audience": "aud-1", "subject": "subject-1", "activatedAt": json.Number("100")}}
	}
	data := func() map[string]any {
		return map[string]any{"request": approvalID, "readerKey": readerKey, "grant": spaceGrant(p)}
	}
	if _, err := authorizeSpace(p, config(), data(), 200); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(c, d map[string]any){
		"request":     func(c, d map[string]any) { d["request"] = cardReq },
		"key":         func(c, d map[string]any) { d["readerKey"] = "K" },
		"space":       func(c, d map[string]any) { d["grant"].(map[string]any)["space"] = "other" },
		"store space": func(c, d map[string]any) { c["store"].(map[string]any)["space"] = "other" },
		"audience":    func(c, d map[string]any) { d["grant"].(map[string]any)["audience"] = "other" },
		"subject":     func(c, d map[string]any) { d["grant"].(map[string]any)["subject"] = "other" },
		"reader":      func(c, d map[string]any) { d["grant"].(map[string]any)["reader"] = "ztatement_card_reader" },
		"purpose":     func(c, d map[string]any) { d["grant"].(map[string]any)["purpose"] = "card-authorization" },
		"directFrom":  func(c, d map[string]any) { d["grant"].(map[string]any)["directFrom"] = json.Number("1") },
		"activated":   func(c, d map[string]any) { c["store"].(map[string]any)["activatedAt"] = json.Number("99") },
		"future":      func(c, d map[string]any) { d["grant"].(map[string]any)["validFrom"] = json.Number("300") },
		"zero":        func(c, d map[string]any) { d["grant"].(map[string]any)["validFrom"] = json.Number("0") },
		"float":       func(c, d map[string]any) { d["grant"].(map[string]any)["validFrom"] = json.Number("100.0") },
		"bool":        func(c, d map[string]any) { d["grant"].(map[string]any)["validFrom"] = true },
		"expires":     func(c, d map[string]any) { d["grant"].(map[string]any)["expiresAt"] = json.Number("2000000000") },
		"no grant":    func(c, d map[string]any) { delete(d, "grant") },
		"null subject": func(c, d map[string]any) {
			d["grant"].(map[string]any)["subject"] = nil
			c["store"].(map[string]any)["subject"] = nil
		},
	} {
		c, d := config(), data()
		change(c, d)
		if _, err := authorizeSpace(p, c, d, 200); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAuthorizeCard(t *testing.T) {
	p := &Profile{Space: "space-1", Audience: "aud-1"}
	bound := map[string]any{"space": "space-1", "subject": "subject-1", "bot": "bot_1"}
	data := func() map[string]any {
		return map[string]any{"request": cardReq, "readerKey": readerKey, "grant": map[string]any{
			"space": "space-1", "subject": "subject-1", "audience": "aud-1", "reader": "ztatement_card_reader",
			"purpose": "card-authorization", "validFrom": json.Number("100"), "expiresAt": json.Number("253402300799")}}
	}
	if _, err := authorizeCard(p, bound, data(), 200); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(d map[string]any){
		"request":    func(d map[string]any) { d["request"] = "x" },
		"reader":     func(d map[string]any) { d["grant"].(map[string]any)["reader"] = "ztatement_reader" },
		"purpose":    func(d map[string]any) { d["grant"].(map[string]any)["purpose"] = "group-observation" },
		"subject":    func(d map[string]any) { d["grant"].(map[string]any)["subject"] = "other" },
		"directFrom": func(d map[string]any) { d["grant"].(map[string]any)["directFrom"] = json.Number("1") },
		"future":     func(d map[string]any) { d["grant"].(map[string]any)["validFrom"] = json.Number("201") },
	} {
		d := data()
		change(d)
		if _, err := authorizeCard(p, bound, d, 200); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDirectStart(t *testing.T) {
	p := &Profile{Space: "space-1", Audience: "aud-1"}
	r := &Review{Site: reviewSite, Manifest: reviewMan, Image: apiImage}
	grant := spaceGrant(p)
	record := func() map[string]any {
		value := map[string]any{"client": "c"}
		for k, v := range grant {
			if k != "wrappedKey" {
				value[k] = v
			}
		}
		value["validFrom"] = json.Number("200")
		digest, _ := reviewDigest(r, value)
		request, _ := directRequest(map[string]any{"request": digest, "expiresAt": value["expiresAt"]}, approvalID)
		return map[string]any{"purpose": "direct-bot-observation-v1", "parent": approvalID, "review": value,
			"validFrom": json.Number("300"), "request": request}
	}
	if start, err := directStart(r, record(), approvalID, grant, 300); err != nil || start != 300 {
		t.Fatal(start, err)
	}
	for name, change := range map[string]func(m map[string]any){
		"purpose":      func(m map[string]any) { m["purpose"] = "x" },
		"parent":       func(m map[string]any) { m["parent"] = cardReq },
		"extra key":    func(m map[string]any) { m["review"].(map[string]any)["extra"] = 1 },
		"wrapped key":  func(m map[string]any) { m["review"].(map[string]any)["wrappedKey"] = "w" },
		"field":        func(m map[string]any) { m["review"].(map[string]any)["subject"] = "other" },
		"early":        func(m map[string]any) { m["validFrom"] = json.Number("200") },
		"future":       func(m map[string]any) { m["validFrom"] = json.Number("301") },
		"request":      func(m map[string]any) { m["request"] = cardReq },
		"float start":  func(m map[string]any) { m["validFrom"] = json.Number("300.0") },
		"no client":    func(m map[string]any) { delete(m["review"].(map[string]any), "client") },
		"review shape": func(m map[string]any) { m["review"] = "x" },
	} {
		m := record()
		change(m)
		if _, err := directStart(r, m, approvalID, grant, 300); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Another console image gives another request.
	other := *r
	other.Image = newImage
	if _, err := directStart(&other, record(), approvalID, grant, 300); err == nil {
		t.Error("a record reviewed under another console accepted")
	}
}

func TestIsoformat(t *testing.T) {
	if got := isoformat(time.Unix(nowUnix, 0)); got != "2025-12-17T19:33:20+00:00" {
		t.Fatal(got)
	}
	if got := isoformat(time.Unix(nowUnix, 1500)); got != "2025-12-17T19:33:20.000001+00:00" {
		t.Fatal(got)
	}
}

func TestParseLaunch(t *testing.T) {
	spec, err := parseLaunch([]string{
		"--release", "/opt/ztatement/space-v1/" + spaceRev, "--state", "/var/lib/ztatement-space",
		"--open", "binding.json=/etc/ztatement-space/binding.json", "--open", "local.pem=/etc/ztatement-space/local.pem",
		"--uid", "61234", "--gid", "61234", "--families", "inet,unix",
		"--", "/usr/local/bin/python3", "-IB", "ops/launch.py",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(spec.names, ":") != "binding.json:local.pem" || spec.uid != 61234 ||
		len(spec.families) != 2 || spec.command[2] != "ops/launch.py" {
		t.Fatalf("%+v", spec)
	}
	base := []string{"--release", "/opt/ztatement/card-v1/" + cardRev, "--families", "unix"}
	for name, extra := range map[string][]string{
		"no command":      {},
		"relative":        {"--", "python3"},
		"root uid":        {"--uid", "0", "--gid", "5", "--", "/x"},
		"uid alone":       {"--uid", "5", "--", "/x"},
		"groups alone":    {"--groups", "5", "--", "/x"},
		"bad group":       {"--uid", "5", "--gid", "5", "--groups", "a", "--", "/x"},
		"family":          {"--families", "netlink", "--", "/x"},
		"open name":       {"--open", "a/b=/x", "--", "/x"},
		"open path":       {"--open", "a=x", "--", "/x"},
		"unknown flag":    {"--privileged", "--", "/x"},
		"release outside": {"--release", "/tmp/r", "--", "/x"},
	} {
		if _, err := parseLaunch(append(append([]string{}, base...), extra...)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := parseLaunch([]string{"--release", "/opt/ztatement/x", "--", "/x"}); err == nil {
		t.Error("no families accepted")
	}
}

func TestSocketFilter(t *testing.T) {
	const amd64, arm64, i386 = 0xC000003E, 0xC00000B7, 0x40000003
	const socketAMD64, pairAMD64, socketARM64, pairARM64 = 41, 53, 198, 199
	allow, eperm, eafnosupport := uint32(retAllow), uint32(retErrno|errEPERM), uint32(retErrno|errAFNOSUPPORT)
	families := []uint32{2, 1} // inet, unix
	amd := socketFilter(amd64, true, []uint32{socketAMD64, pairAMD64}, families)
	arm := socketFilter(arm64, false, []uint32{socketARM64, pairARM64}, families)
	for _, tc := range []struct {
		name             string
		prog             []bpfInsn
		arch, nr, domain uint32
		want             uint32
	}{
		{"inet", amd, amd64, socketAMD64, 2, allow},
		{"unix", amd, amd64, socketAMD64, 1, allow},
		{"inet6", amd, amd64, socketAMD64, 10, eafnosupport},
		{"netlink", amd, amd64, socketAMD64, 16, eafnosupport},
		{"pair unix", amd, amd64, pairAMD64, 1, allow},
		{"pair inet6", amd, amd64, pairAMD64, 10, eafnosupport},
		{"pair tipc", amd, amd64, pairAMD64, 30, eafnosupport},
		{"packet", arm, arm64, socketARM64, 17, eafnosupport},
		{"arm unix", arm, arm64, socketARM64, 1, allow},
		{"arm pair unix", arm, arm64, pairARM64, 1, allow},
		{"arm pair netlink", arm, arm64, pairARM64, 16, eafnosupport},
		{"read", amd, amd64, 0, 16, allow},
		{"connect", amd, amd64, 42, 16, allow},
		{"x32 socket", amd, amd64, 0x40000000 + socketAMD64, 16, eperm},
		{"i386", amd, i386, 359, 16, eperm},
		{"foreign on arm", arm, amd64, socketAMD64, 1, eperm},
	} {
		if got := runFilter(tc.prog, tc.arch, tc.nr, tc.domain); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
	six := socketFilter(amd64, true, []uint32{socketAMD64, pairAMD64}, []uint32{2, 10, 1})
	for nr, want := range map[uint32]uint32{socketAMD64: allow, pairAMD64: allow} {
		if runFilter(six, amd64, nr, 10) != want || runFilter(six, amd64, nr, 16) != eafnosupport {
			t.Errorf("inet6 list, call %d", nr)
		}
	}
}

// The deployment's example configuration is one the supervisor accepts.
func TestExampleConfig(t *testing.T) {
	raw := repoFile(t, "ops/supervisor/config.example.json")
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(); err != nil || !c.Follow {
		t.Fatal(err)
	}
}
