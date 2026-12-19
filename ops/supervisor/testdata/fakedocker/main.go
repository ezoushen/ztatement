// Command fakedocker is the docker CLI for the supervisor tests: the Go supervisor and the Python
// supervisors run against it. ZS_FAKE_DOCKER names its state directory: answers.json holds the
// replies, every call is appended to log.jsonl, and a file "role" stands for the reader login.
// It is built without the race detector, once per test run (see TestMain).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The psql command both supervisors pass to docker exec, written out again on purpose.
const psql = `exec psql -X --no-password -Atq --set ON_ERROR_STOP=1 --username="${POSTGRES_USER:-postgres}" --dbname="${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"`

const canaryName = "ztatement-standing-canary"

func main() {
	os.Exit(fakeDocker(os.Getenv("ZS_FAKE_DOCKER"), os.Args[1:]))
}

// answers is what the fake docker replies. The tests may rewrite it while a supervisor runs.
type answers struct {
	API          []string `json:"api"`
	APIImage     string   `json:"apiImage"`
	APIHealth    string   `json:"apiHealth"`
	PGImage      string   `json:"pgImage"`
	Networks     string   `json:"networks"`
	Driver       string   `json:"driver"`
	Database     string   `json:"database"`
	Canary       string   `json:"canary"`
	CanaryExit   int      `json:"canaryExit"`
	CanaryLife   string   `json:"canaryLife,omitempty"` // how long the canary runs after its answer
	Ready        string   `json:"ready"`
	ProviderLife string   `json:"providerLife"`
	// ReadyDelay waits before the provider's ready line.
	ReadyDelay string `json:"readyDelay,omitempty"`
	// EditBeforeReady changes one file just before the provider's ready line: path, old, new.
	EditBeforeReady []string `json:"editBeforeReady,omitempty"`
}

type call struct {
	Argv  []string          `json:"argv"`
	Stdin string            `json:"stdin,omitempty"`
	Files map[string]string `json:"files,omitempty"` // the auth directory as the provider sees it
	Modes map[string]string `json:"modes,omitempty"`
}

var psqlArgs = []string{"exec", "--user", "postgres", "-i", "pg1", "sh", "-eu", "-c", psql}

func fakeDocker(state string, argv []string) int {
	if state == "" {
		return 3
	}
	var a answers
	raw, err := os.ReadFile(filepath.Join(state, "answers.json"))
	if err != nil || json.Unmarshal(raw, &a) != nil {
		return 3
	}
	c := call{Argv: argv}
	if len(argv) > 0 && (argv[0] == "exec" || argv[0] == "run") {
		in, _ := io.ReadAll(os.Stdin)
		c.Stdin = string(in)
	}
	if len(argv) > 0 && argv[0] == "run" {
		c.Files, c.Modes = snapshot(argv)
	}
	if f, err := os.OpenFile(filepath.Join(state, "log.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
		line, _ := json.Marshal(c)
		f.Write(append(line, '\n')) //nolint:errcheck
		f.Close()
	}
	out, code := reply(state, a, argv, c.Stdin)
	fmt.Print(out)
	return code
}

var roleComment = regexp.MustCompile(`COMMENT ON ROLE \w+ IS '([^']+)'`)

func reply(state string, a answers, argv []string, stdin string) (string, int) {
	role := filepath.Join(state, "role")
	join := strings.Join(argv, " ")
	switch {
	case join == "context inspect --format {{.Endpoints.docker.Host}}":
		return "unix:///var/run/docker.sock\n", 0
	case join == "ps -q --filter label=com.docker.compose.project=rakazo --filter label=com.docker.compose.service=api":
		return strings.Join(a.API, "\n") + "\n", 0
	case join == "ps -q --filter label=com.docker.compose.project=rakazo --filter label=com.docker.compose.service=postgres":
		return "pg1\n", 0
	case len(argv) == 4 && join == "inspect --format {{.Image}} "+argv[3]:
		if argv[3] == "pg1" {
			return a.PGImage + "\n", 0
		}
		return a.APIImage + "\n", 0
	case len(argv) == 4 && join == "inspect --format {{.State.Health.Status}} "+argv[3]:
		return a.APIHealth + "\n", 0
	case join == "inspect --format {{json .NetworkSettings.Networks}} pg1":
		return a.Networks + "\n", 0
	case len(argv) == 5 && join == "network inspect --format {{.Driver}} "+argv[4]:
		return a.Driver + "\n", 0
	case strings.HasPrefix(join, "ps -aq --filter name=^/"):
		return "", 0
	case len(argv) == 3 && argv[0] == "stop" && argv[1] == "--time=5":
		return "", 0
	case equal(argv, psqlArgs):
		switch {
		case strings.HasPrefix(stdin, "SELECT current_database()"):
			return a.Database + "\n", 0
		case strings.HasPrefix(stdin, "SELECT coalesce(shobj_description"):
			text, _ := os.ReadFile(role)
			return string(text) + "\n", 0
		case strings.HasPrefix(stdin, "BEGIN;\n        SET LOCAL lock_timeout"):
			m := roleComment.FindStringSubmatch(stdin)
			if m == nil || os.WriteFile(role, []byte(m[1]), 0o600) != nil {
				return "", 1
			}
			return "", 0
		case strings.HasPrefix(stdin, "ALTER ROLE "):
			return "", 0
		case strings.HasPrefix(stdin, "BEGIN; REVOKE SELECT"):
			os.Remove(role) //nolint:errcheck
			return "", 0
		}
	case len(argv) > 0 && argv[0] == "run":
		return provide(a, argv)
	}
	return "", 1
}

func equal(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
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

func snapshot(argv []string) (map[string]string, map[string]string) {
	files, modes := map[string]string{}, map[string]string{}
	for _, dst := range []string{"/run/rakazo-ztatement", "/run/rakazo-ztatement-card"} {
		dir := mount(argv, dst)
		if dir == "" {
			continue
		}
		if st, err := os.Stat(dir); err == nil {
			modes["auth"] = fmt.Sprintf("%04o", st.Mode().Perm())
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			text, _ := os.ReadFile(p)
			files[e.Name()] = string(text)
			if st, err := os.Stat(p); err == nil {
				modes[e.Name()] = fmt.Sprintf("%04o", st.Mode().Perm())
			}
		}
	}
	for _, dst := range []string{"/run/ztatement", "/run/ztatement-card"} {
		if dir := mount(argv, dst); dir != "" {
			if st, err := os.Stat(dir); err == nil {
				modes["feed"] = fmt.Sprintf("%04o", st.Mode().Perm())
			}
		}
	}
	return files, modes
}

// provide is the provider (or canary) container: a socket in the feed, the ready line, then a
// short life.
func provide(a answers, argv []string) (string, int) {
	if flagValue(argv, "--name") == canaryName {
		fmt.Print(a.Canary)
		os.Stdout.Sync() //nolint:errcheck
		if life, err := time.ParseDuration(a.CanaryLife); err == nil {
			time.Sleep(life)
		}
		return "", a.CanaryExit
	}
	sock := ""
	if dir := mount(argv, "/run/ztatement"); dir != "" {
		sock = filepath.Join(dir, "space-provider.sock")
	} else if dir := mount(argv, "/run/ztatement-card"); dir != "" {
		sock = filepath.Join(dir, "provider.sock")
	}
	if sock == "" {
		return "", 1
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return "", 1
	}
	l.SetUnlinkOnClose(false)
	if delay, err := time.ParseDuration(a.ReadyDelay); err == nil {
		time.Sleep(delay)
	}
	if e := a.EditBeforeReady; len(e) == 3 {
		text, err := os.ReadFile(e[0])
		if err != nil || os.WriteFile(e[0], []byte(strings.Replace(string(text), e[1], e[2], 1)), 0o600) != nil {
			return "", 1
		}
	}
	fmt.Print(a.Ready)
	os.Stdout.Sync() //nolint:errcheck
	life, _ := time.ParseDuration(a.ProviderLife)
	time.Sleep(life)
	l.Close()
	return "", 0
}
