package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Host holds everything the supervisor reads from or does to the machine. Production uses
// production(); tests replace the root prefix, the owner uid, the docker binary and chown.
type Host struct {
	Root     string // prefix for every absolute path; empty in production
	Docker   string // docker CLI
	Chown    func(path string, uid, gid int) error
	Owner    func(path string) (uid, gid int, err error) // lstat owner
	Euid     func() int
	Random   io.Reader // passwords and salts
	Hostname func() (string, error)
	Getenv   func(string) string
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error
	Out      io.Writer // short status lines, never approval or database data
}

func production() *Host {
	return &Host{
		Docker:   "docker",
		Chown:    os.Lchown,
		Owner:    lstatOwner,
		Euid:     os.Geteuid,
		Random:   rand.Reader,
		Hostname: os.Hostname,
		Getenv:   os.Getenv,
		Now:      time.Now,
		Sleep:    sleep,
		Out:      os.Stdout,
	}
}

func lstatOwner(p string) (int, int, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return 0, 0, err
	}
	sys := st.Sys().(*syscall.Stat_t)
	return int(sys.Uid), int(sys.Gid), nil
}

// root reports whether p belongs to uid 0.
func (h *Host) root(p string) bool {
	uid, _, err := h.Owner(p)
	return err == nil && uid == 0
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (h *Host) path(p string) string {
	return filepath.Join(h.Root, p)
}

// checked is the Python releases' checked(): stdin and stderr closed, 15 s, trimmed stdout.
func (h *Host) checked(ctx context.Context, args ...string) (string, error) {
	return h.run(ctx, "", args...)
}

// run is checked() with optional stdin text, as sql() uses.
func (h *Host) run(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Docker, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Stderr = nil
	cmd.Env = h.dockerEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// dockerEnv passes only what the CLI needs. DOCKER_HOST and DOCKER_CONTEXT are refused earlier.
func (h *Host) dockerEnv() []string {
	env := []string{"PATH=" + h.Getenv("PATH")}
	if home := h.Getenv("HOME"); home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}

func (h *Host) say(format string, args ...any) {
	fmt.Fprintf(h.Out, format+"\n", args...)
}

var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)
var digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,192}$`)

func require(ok bool, what string) error {
	if !ok {
		return errors.New(what)
	}
	return nil
}

// resolved is Path.resolve() == path: no symbolic link anywhere on the path.
func resolved(p string) bool {
	r, err := filepath.EvalSymlinks(p)
	return err == nil && r == p
}

// load is the releases' load(): a regular root file, mode exactly 0600, one link, 1..8192 bytes.
func (h *Host) load(p string) (map[string]any, []byte, error) {
	full := h.path(p)
	if !resolved(full) {
		return nil, nil, errors.New("approval path")
	}
	st, err := os.Lstat(full)
	if err != nil {
		return nil, nil, fmt.Errorf("approval: %w", err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		return nil, nil, errors.New("approval mode")
	}
	if !h.root(full) || sys.Nlink != 1 || st.Size() <= 0 || st.Size() > 8192 {
		return nil, nil, errors.New("approval owner")
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, nil, fmt.Errorf("approval: %w", err)
	}
	v, err := decode(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("approval: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, nil, errors.New("approval shape")
	}
	return obj, raw, nil
}

// manifest is `sha256sum --quiet --check MANIFEST` in the release, which every unit runs first.
// Unlike sha256sum without --strict, a malformed line also fails.
func manifest(release string) error {
	f, err := os.Open(filepath.Join(release, "MANIFEST"))
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	defer f.Close()
	line := regexp.MustCompile(`^([a-f0-9]{64})  (\S.*)$`)
	scan := bufio.NewScanner(f)
	n := 0
	for scan.Scan() {
		m := line.FindStringSubmatch(scan.Text())
		if m == nil || filepath.IsAbs(m[2]) || strings.Contains("/"+m[2]+"/", "/../") {
			return errors.New("manifest line")
		}
		data, err := os.ReadFile(filepath.Join(release, m[2]))
		if err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != m[1] {
			return errors.New("manifest mismatch")
		}
		n++
	}
	if err := scan.Err(); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	return require(n > 0, "empty manifest")
}

// absent is getent's "not found" for a uid or gid, read from the host's account files.
func (h *Host) absent(file string, id int) (bool, error) {
	data, err := os.ReadFile(h.path(file))
	if err != nil {
		return false, fmt.Errorf("account file: %w", err)
	}
	for _, row := range strings.Split(string(data), "\n") {
		fields := strings.Split(row, ":")
		if len(fields) >= 3 && fields[2] == strconv.Itoa(id) {
			return false, nil
		}
	}
	return true, nil
}

// group is grp.getgrnam(name).gr_gid from the host's group file.
func (h *Host) group(file, name string) (int, error) {
	data, err := os.ReadFile(h.path(file))
	if err != nil {
		return 0, fmt.Errorf("group file: %w", err)
	}
	for _, row := range strings.Split(string(data), "\n") {
		fields := strings.Split(row, ":")
		if len(fields) >= 3 && fields[0] == name {
			gid, err := strconv.Atoi(fields[2])
			if err != nil || gid <= 0 {
				return 0, errors.New("group id")
			}
			return gid, nil
		}
	}
	return 0, errors.New("no such group")
}
