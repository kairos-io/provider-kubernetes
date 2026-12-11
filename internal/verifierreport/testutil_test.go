package verifierreport

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

// fakePassword stands in for a registry credential in a dump.
const fakePassword = "hunter2-FAKE-REGISTRY-PASSWORD"

// criDefaults are the five CRI images keys at their wanted values.
func criDefaults() map[string]string {
	return map[string]string{
		"use_local_image_pull":         "false",
		"max_concurrent_downloads":     "3",
		"disable_snapshot_annotations": "true",
		"discard_unpacked_layers":      "false",
		"image_pull_with_sync_fs":      "false",
	}
}

// dumpText builds a document in the shape of the measured `containerd config
// dump` output: single-quoted headers and values, bin_dir in two tables,
// max_concurrent_downloads in two tables, and a secret-bearing auths table.
// cri keys map to raw TOML values; a missing key is omitted; extraCRI lines are
// appended verbatim to the CRI images table.
func dumpText(cri map[string]string, binDir string, extraCRI ...string) string {
	var b strings.Builder
	b.WriteString("version = 3\ndisabled_plugins = ['io.containerd.internal.v1.opt']\n\n")
	b.WriteString("[plugins.'io.containerd.cri.v1.runtime'.cni]\n  bin_dir = ''\n  conf_dir = '/etc/cni/net.d'\n\n")
	b.WriteString("[plugins.'io.containerd.cri.v1.images']\n")
	keys := make([]string, 0, len(cri))
	for k := range cri {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "  %s = %s\n", k, cri[k])
	}
	for _, l := range extraCRI {
		b.WriteString("  " + l + "\n")
	}
	b.WriteString("\n[plugins.'io.containerd.cri.v1.images'.registry]\n  config_path = '/etc/containerd/certs.d'\n\n")
	b.WriteString("[plugins.\"io.containerd.grpc.v1.cri\".registry.auths.\"registry.example.internal\"]\n")
	fmt.Fprintf(&b, "  username = 'robot'\n  password = '%s'\n  auth = 'cm9ib3Q6%s'\n\n", fakePassword, fakePassword)
	b.WriteString("[plugins.'io.containerd.transfer.v1.local']\n  max_concurrent_downloads = 3\n  max_concurrent_uploaded_layers = 3\n\n")
	if binDir != "\x00" {
		b.WriteString("[plugins.'io.containerd.image-verifier.v1.bindir']\n")
		fmt.Fprintf(&b, "  bin_dir = '%s'\n  max_verifiers = 10\n  per_verifier_timeout = '10s'\n", binDir)
	}
	return b.String()
}

func goodDump() string { return dumpText(criDefaults(), imageverifier.BinDir) }

func goodDir() DirFact {
	return DirFact{
		State: PathPresent, Kind: KindDirectory, Listed: true, Count: 1,
		Entries: []EntryFact{{
			Name: imageverifier.BinName, State: PathPresent, Kind: KindRegular,
			UID: 0, UIDOK: true, Perm: 0o755,
		}},
	}
}

// goodDigest is a plausible sha256 in the form the report prints: 64 lowercase
// hex characters. Its value is arbitrary; what matters in the tests is whether
// the two sides match.
const goodDigest = "3b1f2c8d4e5a6079819243a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f"

func goodInputs() Inputs {
	return Inputs{
		Dump:         ExecOutput{Failure: FailureNone, Stdout: goodDump()},
		Deprecations: ExecOutput{Failure: FailureNone},
		Freshness: Freshness{
			ConfigMtime: Stamp{100, true},
			ProcMtime:   Stamp{200, true},
			StatStart:   Stamp{200, true},
			// Later than every other stamp: the healthy case is a clock that is
			// ahead of the config's mtime, so the future-mtime branch is inert.
			Now:     Stamp{300, true},
			Cmdline: []string{"/usr/bin/containerd"}, CmdlineOK: true,
		},
		BinDir:       goodDir(),
		LegacyBinDir: DirFact{State: PathAbsent},
		// The healthy case: both paths are regular files with identical bytes,
		// which is what a node renders on every boot, since ConfigPath is
		// restored from the image each time.
		ConfigContent: ConfigContent{
			Installed: FileContent{State: PathPresent, Kind: KindRegular, Size: 9216, SHA256: goodDigest, Failure: FailureNone},
			Reference: FileContent{State: PathPresent, Kind: KindRegular, Size: 9216, SHA256: goodDigest, Failure: FailureNone},
		},
	}
}

func find(r Report, c Check) Finding {
	for _, f := range r.Findings {
		if f.Check == c {
			return f
		}
	}
	panic("no finding for " + string(c))
}

// recorder is a Logf that keeps every rendered line and its level.
type recorder struct {
	mu     sync.Mutex
	levels []Level
	lines  []string
}

func (r *recorder) logf(l Level, format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.levels = append(r.levels, l)
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func render(rep Report) *recorder {
	r := &recorder{}
	Log(rep, r.logf)
	return r
}

// fakeRunner is a kubeadm.Runner with a scripted outcome.
type fakeRunner struct {
	res      kubeadm.Result
	err      error
	panicVal any
	block    bool
	calls    [][]string
}

func (f *fakeRunner) Run(ctx context.Context, args ...string) (kubeadm.Result, error) {
	f.calls = append(f.calls, args)
	if f.panicVal != nil {
		panic(f.panicVal)
	}
	if f.block {
		<-ctx.Done()
		return kubeadm.Result{ExitCode: -1}, fmt.Errorf("killed: %w", ctx.Err())
	}
	return f.res, f.err
}

// bannedTokens are words that would read as a verdict on the control. Matched
// on word boundaries, so "bypass" is not "pass".
var bannedRe = regexp.MustCompile(`(?i)\b(pass|fail|in force|enforced|active|enabled|effective|verified|compliant|secure|protected|healthy)\b`)
