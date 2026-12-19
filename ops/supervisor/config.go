package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

// CONFIG replaces the digests that the Python releases carry as constants. It holds no secret.
const CONFIG = "/etc/ztatement-supervisor/config.json"

// The host's account files, mounted read-only for the getent and getgrnam checks.
const (
	PASSWD = "/host/etc/passwd"
	GROUP  = "/host/etc/group"
)

type Review struct {
	Site     string `json:"site"`
	Manifest string `json:"manifest"`
	Image    string `json:"image"`
}

type Origin struct {
	Release string `json:"release"`
	API     string `json:"api,omitempty"` // the reviewed api image; only without follow
	PG      string `json:"pg"`
	// Space only: the console digests a direct approval was reviewed under, and the group
	// the Space source runs in (the unit's dynamic group under systemd).
	Review    *Review `json:"review,omitempty"`
	SourceGID int     `json:"sourceGid,omitempty"`
	// Space only, for a release built with its site profile written into its code: see Inline.
	Inline *Inline `json:"inline,omitempty"`
}

// Inline describes a Space release that carries its site profile as constants in
// ops/site_console.py and ops/standing_origin.py instead of ops/site.json. Every value must equal
// the release's own constant (inlineProfile checks them); without this block the repository's
// defaults apply.
type Inline struct {
	SourceHost    string `json:"sourceHost"`
	Space         string `json:"space"`
	Audience      string `json:"audience"`
	AccountMatch  string `json:"accountMatch"` // SHA-256 of the release's ops/account_match.sql
	ProviderUID   int    `json:"providerUid"`
	ProviderGID   int    `json:"providerGid"`
	ProviderImage string `json:"providerImage"`
}

var (
	hostLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	audienceRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._~/-]{0,511}$`)
)

// providerIDs is the Space provider's uid and gid: the release's, or the repository's.
func (o *Origin) providerIDs() (int, int) {
	if o.Inline != nil {
		return o.Inline.ProviderUID, o.Inline.ProviderGID
	}
	return spaceOrigin.UID, spaceOrigin.GID
}

func (in *Inline) validate() error {
	id := func(n int) bool { return 0 < n && n < 1<<31-1 }
	if !hostLabelRE.MatchString(in.SourceHost) || !idRE.MatchString(in.Space) ||
		!audienceRE.MatchString(in.Audience) || !hex64.MatchString(in.AccountMatch) ||
		!id(in.ProviderUID) || !id(in.ProviderGID) || !digestRE.MatchString(in.ProviderImage) {
		return errors.New("config inline")
	}
	return nil
}

type Canary struct {
	Group      string `json:"group"`
	Bot        string `json:"bot"`
	MessageID  string `json:"messageId"`
	TextSha256 string `json:"textSha256"`
}

type Config struct {
	Space  *Origin `json:"space,omitempty"`
	Card   *Origin `json:"card,omitempty"`
	Follow bool    `json:"follow"`
	Canary *Canary `json:"canary,omitempty"`
}

var hex40 = regexp.MustCompile(`^[a-f0-9]{40}$`)

func (h *Host) config() (*Config, error) {
	full := h.path(CONFIG)
	if !resolved(full) {
		return nil, errors.New("config path")
	}
	st, err := os.Lstat(full)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || !h.root(full) ||
		sys.Nlink != 1 || st.Size() <= 0 || st.Size() > 8192 {
		return nil, errors.New("config file")
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("config trailing data")
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	if c.Space == nil && c.Card == nil {
		return errors.New("config names no origin")
	}
	for kind, o := range map[string]*Origin{"space-v1": c.Space, "card-v1": c.Card} {
		if o == nil {
			continue
		}
		if filepath.Dir(o.Release) != "/opt/ztatement/"+kind || !hex40.MatchString(filepath.Base(o.Release)) {
			return errors.New("config release")
		}
		if !digestRE.MatchString(o.PG) {
			return errors.New("config pg")
		}
		// Follow takes the api image from the running container; a pinned one would be ignored.
		if c.Follow == (o.API != "") || (o.API != "" && !digestRE.MatchString(o.API)) {
			return errors.New("config api")
		}
	}
	if s := c.Space; s != nil {
		r := s.Review
		if r == nil || !hex40.MatchString(r.Site) || !hex64.MatchString(r.Manifest) || !digestRE.MatchString(r.Image) {
			return errors.New("config review")
		}
		if s.Inline != nil {
			if err := s.Inline.validate(); err != nil {
				return err
			}
			// Such a release has no canary to run, and it pins its api image in its code.
			if c.Follow {
				return errors.New("config inline follow")
			}
		}
		uid, gid := s.providerIDs()
		if s.SourceGID <= 0 || s.SourceGID == gid || s.SourceGID == uid {
			return errors.New("config sourceGid")
		}
	}
	if c.Card != nil && (c.Card.Review != nil || c.Card.SourceGID != 0 || c.Card.Inline != nil) {
		return errors.New("config card")
	}
	// The canary reads under the Space grant, so following needs the Space origin and a pin.
	if c.Follow != (c.Canary != nil) || (c.Follow && c.Space == nil) {
		return errors.New("config follow")
	}
	if p := c.Canary; p != nil {
		if !idRE.MatchString(p.Group) || !idRE.MatchString(p.Bot) || !idRE.MatchString(p.MessageID) ||
			!hex64.MatchString(p.TextSha256) {
			return errors.New("config canary")
		}
	}
	return nil
}
