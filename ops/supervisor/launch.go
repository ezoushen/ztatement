package main

// launch starts a Python service of a release the way its systemd unit does, for a container:
//
//   - ExecStartPre=sha256sum --check MANIFEST      -> the release MANIFEST is checked first
//   - OpenFile=PATH:NAME:read-only                  -> --open NAME=PATH, opened as root and passed
//     as fds 3.. with LISTEN_FDS, LISTEN_FDNAMES and LISTEN_PID
//   - DynamicUser / User / Group                    -> --uid, --gid, --groups (after opening)
//   - NoNewPrivileges, RestrictAddressFamilies      -> no_new_privs and a seccomp filter on socket(2)
//     and socketpair(2)
//   - StateDirectory, WorkingDirectory, UMask=0077  -> --state, the release, umask 077

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type launchSpec struct {
	release  string
	state    string
	names    []string
	paths    []string
	uid, gid int
	groups   []int
	families []uint32
	command  []string
}

var familyNumbers = map[string]uint32{"unix": 1, "inet": 2, "inet6": 10}

type openFlag struct{ spec *launchSpec }

func (o openFlag) String() string { return "" }
func (o openFlag) Set(v string) error {
	name, path, ok := strings.Cut(v, "=")
	if !ok || name == "" || strings.ContainsAny(name, ":/") || !strings.HasPrefix(path, "/") {
		return errors.New("--open NAME=/path")
	}
	o.spec.names = append(o.spec.names, name)
	o.spec.paths = append(o.spec.paths, path)
	return nil
}

func parseLaunch(args []string) (*launchSpec, error) {
	spec := &launchSpec{uid: -1, gid: -1}
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&spec.release, "release", "", "release directory")
	fs.StringVar(&spec.state, "state", "", "state directory")
	fs.Var(openFlag{spec}, "open", "NAME=PATH, repeatable, in fd order")
	fs.IntVar(&spec.uid, "uid", -1, "user to run as")
	fs.IntVar(&spec.gid, "gid", -1, "group to run as")
	groups := fs.String("groups", "", "supplementary groups")
	families := fs.String("families", "", "allowed socket families")
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("launch flags: %w", err)
	}
	spec.command = fs.Args()
	if spec.release == "" || !strings.HasPrefix(spec.release, "/opt/ztatement/") || len(spec.command) == 0 ||
		!strings.HasPrefix(spec.command[0], "/") {
		return nil, errors.New("launch: release and an absolute command are required")
	}
	if (spec.uid < 0) != (spec.gid < 0) || spec.uid == 0 || spec.gid == 0 {
		return nil, errors.New("launch: --uid and --gid go together and are not root")
	}
	if *groups != "" {
		if spec.uid < 0 {
			return nil, errors.New("launch: --groups needs --uid")
		}
		for _, g := range strings.Split(*groups, ",") {
			n, err := strconv.Atoi(g)
			if err != nil || n <= 0 {
				return nil, errors.New("launch: bad group")
			}
			spec.groups = append(spec.groups, n)
		}
	}
	if *families == "" {
		return nil, errors.New("launch: --families is required")
	}
	for _, f := range strings.Split(*families, ",") {
		n, ok := familyNumbers[f]
		if !ok {
			return nil, errors.New("launch: unknown family")
		}
		spec.families = append(spec.families, n)
	}
	return spec, nil
}

// Classic BPF for seccomp: allow everything except socket(2) and socketpair(2) outside the listed
// families, which fail with EAFNOSUPPORT as under RestrictAddressFamilies (which filters socket(2)
// alone). A foreign architecture (and, on x86-64, the x32 range) fails with EPERM.
const (
	bpfLdWAbs = 0x00 | 0x00 | 0x20
	bpfJeqK   = 0x05 | 0x10 | 0x00
	bpfJgeK   = 0x05 | 0x30 | 0x00
	bpfRetK   = 0x06 | 0x00

	retAllow       = 0x7fff0000
	retErrno       = 0x00050000
	errEPERM       = 1
	errAFNOSUPPORT = 97
	x32Bit         = 0x40000000
)

type bpfInsn struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

func socketFilter(arch uint32, x32 bool, calls, families []uint32) []bpfInsn {
	p := []bpfInsn{
		{Code: bpfLdWAbs, K: 4}, // seccomp_data.arch
		{Code: bpfJeqK, Jt: 1, Jf: 0, K: arch},
		{Code: bpfRetK, K: retErrno | errEPERM},
		{Code: bpfLdWAbs, K: 0}, // seccomp_data.nr
	}
	if x32 {
		p = append(p, bpfInsn{Code: bpfJgeK, Jt: 0, Jf: 1, K: x32Bit}, bpfInsn{Code: bpfRetK, K: retErrno | errEPERM})
	}
	// Each filtered call jumps over the rest of the list and the allow to the domain check.
	for i, nr := range calls {
		p = append(p, bpfInsn{Code: bpfJeqK, Jt: uint8(len(calls) - i), Jf: 0, K: nr})
	}
	p = append(p,
		bpfInsn{Code: bpfRetK, K: retAllow},
		bpfInsn{Code: bpfLdWAbs, K: 16}, // low 32 bits of args[0], the domain
	)
	n := len(families)
	for i, f := range families {
		p = append(p, bpfInsn{Code: bpfJeqK, Jt: uint8(n - i), Jf: 0, K: f})
	}
	return append(p, bpfInsn{Code: bpfRetK, K: retErrno | errAFNOSUPPORT}, bpfInsn{Code: bpfRetK, K: retAllow})
}

// runFilter interprets the filter for one call, for the tests.
func runFilter(p []bpfInsn, arch, nr, domain uint32) uint32 {
	var acc uint32
	for pc := 0; pc < len(p); pc++ {
		in := p[pc]
		switch in.Code {
		case bpfLdWAbs:
			switch in.K {
			case 0:
				acc = nr
			case 4:
				acc = arch
			case 16:
				acc = domain
			}
		case bpfJeqK:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfJgeK:
			if acc >= in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfRetK:
			return in.K
		}
	}
	return 0
}
