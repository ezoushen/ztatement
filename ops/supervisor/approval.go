package main

// Ports of the approval checks in ops/standing_origin.py, ops/card_supervisor.py and the parts of
// ops/site_console.py they import. Every check is kept; a value Python would coerce (a bool or a
// float for an integer) is refused instead.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
)

const UNTIL_REVOKED = 253402300799

// The SHA-256 that ops/site_console.py requires of ops/account_match.sql at import.
const accountMatchSha = "2bcb8d1ffa27733d750c8678b19b3864dbfb8ea17cb005a31ddfd736fd1d03c3"

type Profile struct {
	SourceHost, Space, Audience string
}

func str(m map[string]any, k string) (string, bool) {
	s, ok := m[k].(string)
	return s, ok
}

func num(m map[string]any, k string) (int64, bool) {
	n, ok := m[k].(json.Number)
	if !ok || !integer.MatchString(string(n)) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	return v, err == nil
}

func obj(m map[string]any, k string) (map[string]any, bool) {
	o, ok := m[k].(map[string]any)
	return o, ok
}

var originRE = regexp.MustCompile(`^https://[a-z0-9.-]+(?::[0-9]{1,5})?$`)

// profile reads the release's bound site profile, with site_console's import-time checks when
// the release carries the console (the Space release).
func profile(release string, console bool) (*Profile, error) {
	raw, err := os.ReadFile(filepath.Join(release, "ops", "site.json"))
	if err != nil {
		return nil, fmt.Errorf("site profile: %w", err)
	}
	v, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("site profile: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("site profile shape")
	}
	p := &Profile{}
	var ok1, ok2, ok3 bool
	p.SourceHost, ok1 = str(m, "sourceHost")
	p.Space, ok2 = str(m, "space")
	p.Audience, ok3 = str(m, "audience")
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("site profile fields")
	}
	if console {
		origin, _ := str(m, "origin")
		tmpl, err := os.ReadFile(filepath.Join(release, "ops", "account_match.sql"))
		if err != nil {
			return nil, fmt.Errorf("account match: %w", err)
		}
		sum := sha256.Sum256(tmpl)
		if hex.EncodeToString(sum[:]) != accountMatchSha || !originRE.MatchString(origin) || !idRE.MatchString(p.Space) {
			return nil, errors.New("site console")
		}
	}
	return p, nil
}

// The constants an inline-profile release's Python supervisor uses, each one line that must
// occur exactly once.
var (
	consoleConsts = map[string]*regexp.Regexp{
		"SITE":     regexp.MustCompile(`(?m)^SITE = "([a-f0-9]{40})"$`),
		"MANIFEST": regexp.MustCompile(`(?m)^MANIFEST = "([a-f0-9]{64})"$`),
		"IMAGE":    regexp.MustCompile(`(?m)^IMAGE = "(sha256:[a-f0-9]{64})"$`),
		"SPACE":    regexp.MustCompile(`(?m)^SPACE = "([A-Za-z0-9_-]{1,192})"$`),
		"AUDIENCE": regexp.MustCompile(`(?m)^AUDIENCE = "([A-Za-z0-9][A-Za-z0-9:._~/-]{0,511})"$`),
		"MEMBER":   regexp.MustCompile(`(?m)^MEMBER = "([a-f0-9]{64})"$`),
	}
	originConsts = map[string]*regexp.Regexp{
		"IDS":  regexp.MustCompile(`(?m)^UID, GID = ([0-9]{1,10}), ([0-9]{1,10})$`),
		"PG":   regexp.MustCompile(`(?m)^PG = "(sha256:[a-f0-9]{64})"$`),
		"API":  regexp.MustCompile(`(?m)^    container\("api", "(sha256:[a-f0-9]{64})"\)$`),
		"HOST": regexp.MustCompile(`(?m)^        or os\.uname\(\)\.nodename\.split\("\."\)\[0\] != "([a-z0-9-]{1,63})"$`),
	}
)

// constants reads each named constant from one release file: exactly one match each, or none.
func constants(path string, want map[string]*regexp.Regexp) (map[string][]string, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inline profile: %w", err)
	}
	out := map[string][]string{}
	for name, re := range want {
		m := re.FindAllStringSubmatch(string(src), -1)
		if len(m) != 1 {
			return nil, fmt.Errorf("inline profile: %s in %s", name, filepath.Base(path))
		}
		out[name] = m[0][1:]
	}
	return out, nil
}

// inlineProfile is profile() for a Space release that carries its site profile in its code: no
// ops/site.json, account_match.sql already filled in, and every value the supervisor takes from
// the config equal to the constant that the release's own standing_origin.py would use.
func inlineProfile(release string, o *Origin) (*Profile, error) {
	in := o.Inline
	if _, err := os.Lstat(filepath.Join(release, "ops", "site.json")); !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("inline profile: the release has a site profile")
	}
	sql, err := os.ReadFile(filepath.Join(release, "ops", "account_match.sql"))
	if err != nil {
		return nil, fmt.Errorf("account match: %w", err)
	}
	console, err := constants(filepath.Join(release, "ops", "site_console.py"), consoleConsts)
	if err != nil {
		return nil, err
	}
	origin, err := constants(filepath.Join(release, "ops", "standing_origin.py"), originConsts)
	if err != nil {
		return nil, err
	}
	checks := []struct {
		name      string
		got, want string
	}{
		{"account match", sha(string(sql)), in.AccountMatch},
		{"member", console["MEMBER"][0], in.AccountMatch},
		{"space", console["SPACE"][0], in.Space},
		{"audience", console["AUDIENCE"][0], in.Audience},
		{"provider image", console["IMAGE"][0], in.ProviderImage},
		{"review site", console["SITE"][0], o.Review.Site},
		{"review manifest", console["MANIFEST"][0], o.Review.Manifest},
		{"review image", console["IMAGE"][0], o.Review.Image},
		{"provider uid", origin["IDS"][0], strconv.Itoa(in.ProviderUID)},
		{"provider gid", origin["IDS"][1], strconv.Itoa(in.ProviderGID)},
		{"pg", origin["PG"][0], o.PG},
		{"api", origin["API"][0], o.API},
		{"source host", origin["HOST"][0], in.SourceHost},
	}
	for _, c := range checks {
		if c.got != c.want {
			return nil, fmt.Errorf("inline profile: %s differs from the release", c.name)
		}
	}
	return &Profile{SourceHost: in.SourceHost, Space: in.Space, Audience: in.Audience}, nil
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// spaceBinding is main()'s check of /etc/ztatement-space/binding.json.
func spaceBinding(config map[string]any, release string) (string, error) {
	role, _ := str(config, "role")
	approval, _ := str(config, "approval")
	revision, _ := str(config, "revision")
	if role != "source" || !hex64.MatchString(approval) || revision != filepath.Base(release) {
		return "", errors.New("binding")
	}
	return approval, nil
}

// authorizeSpace is standing_origin.authorize().
func authorizeSpace(p *Profile, config, data map[string]any, now int64) (map[string]any, error) {
	grant, ok := obj(data, "grant")
	store, ok2 := obj(config, "store")
	if !ok || !ok2 {
		return nil, errors.New("grant shape")
	}
	request, _ := str(data, "request")
	approval, _ := str(config, "approval")
	key, _ := str(data, "readerKey")
	from, ok3 := num(grant, "validFrom")
	activated, ok4 := num(store, "activatedAt")
	expires, ok5 := num(grant, "expiresAt")
	_, direct := grant["directFrom"]
	checks := []bool{
		ok3 && ok4 && ok5,
		request == approval && request != "",
		hex64.MatchString(key),
		grant["space"] == p.Space && store["space"] == p.Space,
		grant["audience"] == p.Audience && store["audience"] == p.Audience,
		grant["subject"] != nil && same(grant["subject"], store["subject"]),
		grant["reader"] == "ztatement_reader",
		grant["purpose"] == "group-observation" && !direct,
		0 < from && from == activated && from <= now,
		expires == UNTIL_REVOKED,
	}
	for _, c := range checks {
		if !c {
			return nil, errors.New("grant")
		}
	}
	return grant, nil
}

// reviewDigest is site_console.review_digest() under the console digests the approval names.
func reviewDigest(r *Review, value any) (string, error) {
	s, err := pyDumps([]any{r.Site, r.Manifest, r.Image, value}, ",", ":")
	if err != nil {
		return "", err
	}
	return sha(s), nil
}

// directRequest is site_console.direct_review(base, parent)["request"].
func directRequest(base map[string]any, parent string) (string, error) {
	expires, ok := num(base, "expiresAt")
	request, _ := base["request"].(string)
	if !hex64.MatchString(parent) || !ok || expires != UNTIL_REVOKED {
		return "", errors.New("direct review")
	}
	s, err := pyDumps([]any{"direct-bot-observation-v1", parent, request}, ",", ":")
	if err != nil {
		return "", err
	}
	return sha(s), nil
}

// directStart is standing_origin.direct_start().
func directStart(r *Review, record map[string]any, approval string, grant map[string]any, now int64) (int64, error) {
	value, ok := obj(record, "review")
	if !ok {
		return 0, errors.New("direct shape")
	}
	purpose, _ := str(record, "purpose")
	parent, _ := str(record, "parent")
	if purpose != "direct-bot-observation-v1" || parent != approval {
		return 0, errors.New("direct parent")
	}
	// value.keys() == (grant.keys() - {"wrappedKey"}) | {"client"}
	want := map[string]bool{"client": true}
	for k := range grant {
		if k != "wrappedKey" {
			want[k] = true
		}
	}
	if len(value) != len(want) {
		return 0, errors.New("direct keys")
	}
	for k := range value {
		if !want[k] {
			return 0, errors.New("direct keys")
		}
	}
	for k := range grant {
		if k == "wrappedKey" || k == "validFrom" {
			continue
		}
		if !same(value[k], grant[k]) {
			return 0, errors.New("direct field")
		}
	}
	start, ok1 := num(record, "validFrom")
	reviewed, ok2 := num(value, "validFrom")
	granted, ok3 := num(grant, "validFrom")
	if !ok1 || !ok2 || !ok3 || !(granted < reviewed && reviewed < start && start <= now) {
		return 0, errors.New("direct window")
	}
	digest, err := reviewDigest(r, value)
	if err != nil {
		return 0, err
	}
	request, err := directRequest(map[string]any{"request": digest, "expiresAt": value["expiresAt"]}, approval)
	if err != nil {
		return 0, err
	}
	if got, _ := str(record, "request"); got != request {
		return 0, errors.New("direct request")
	}
	return start, nil
}

// cardScope is card_supervisor.scope(): the card source's bound scope, from its root-owned config.
func (h *Host) cardScope(p *Profile) (map[string]any, error) {
	full := h.path("/etc/ztatement-card/source.json")
	st, err := os.Lstat(full)
	if err != nil || !resolved(full) || !st.Mode().IsRegular() {
		return nil, errors.New("source config")
	}
	if !h.root(full) || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Mode().Perm()&0o037 != 0 {
		return nil, errors.New("source config owner")
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, fmt.Errorf("source config: %w", err)
	}
	v, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("source config: %w", err)
	}
	m, _ := v.(map[string]any)
	reader, _ := obj(m, "reader")
	bound, ok := obj(reader, "scope")
	bot, _ := str(bound, "bot")
	subject, _ := str(bound, "subject")
	if !ok || bound["space"] != p.Space || !idRE.MatchString(bot) || !idRE.MatchString(subject) {
		return nil, errors.New("source scope")
	}
	return bound, nil
}

// authorizeCard is card_supervisor.authorize().
func authorizeCard(p *Profile, bound, data map[string]any, now int64) (map[string]any, error) {
	grant, ok := obj(data, "grant")
	if !ok {
		return nil, errors.New("grant shape")
	}
	request, _ := str(data, "request")
	key, _ := str(data, "readerKey")
	from, ok1 := num(grant, "validFrom")
	expires, ok2 := num(grant, "expiresAt")
	_, direct := grant["directFrom"]
	checks := []bool{
		ok1 && ok2,
		hex64.MatchString(request),
		hex64.MatchString(key),
		grant["space"] == p.Space && bound["space"] == p.Space,
		grant["audience"] == p.Audience,
		grant["subject"] != nil && same(grant["subject"], bound["subject"]),
		grant["reader"] == "ztatement_card_reader",
		grant["purpose"] == "card-authorization" && !direct,
		0 < from && from <= now,
		expires == UNTIL_REVOKED,
	}
	for _, c := range checks {
		if !c {
			return nil, errors.New("grant")
		}
	}
	return grant, nil
}
