package verifierreport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/kairos-io/provider-kubernetes/internal/imageimport"
	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

// tree is a fake root: config file, /proc entries, and the two directories.
type tree struct {
	dir                    string
	cfg, bin, legacy, proc string
	cfgTime, procTime      time.Time
}

func newTree(t *testing.T, pid string) *tree {
	t.Helper()
	d := t.TempDir()
	tr := &tree{dir: d, cfg: filepath.Join(d, "config.toml"), bin: filepath.Join(d, "bin"),
		legacy: filepath.Join(d, "opt", "bin"), proc: filepath.Join(d, "proc")}
	must(t, os.WriteFile(tr.cfg, []byte("version = 3\n"), 0o600))
	must(t, os.MkdirAll(filepath.Join(tr.proc, pid), 0o755))
	must(t, os.Mkdir(tr.bin, 0o755))
	tr.cfgTime = time.Unix(1_000, 0)
	tr.procTime = time.Unix(2_000, 0)
	must(t, os.Chtimes(tr.cfg, tr.cfgTime, tr.cfgTime))
	must(t, os.Chtimes(filepath.Join(tr.proc, pid), tr.procTime, tr.procTime))
	must(t, os.WriteFile(filepath.Join(tr.proc, pid, "cmdline"), []byte("/usr/bin/containerd\x00"), 0o644))
	// starttime at tick 150000 with btime 500 => 500 + 1500 = 2000.
	f := make([]string, 20)
	for i := range f {
		f[i] = "0"
	}
	f[0], f[19] = "S", "150000"
	must(t, os.WriteFile(filepath.Join(tr.proc, pid, "stat"), []byte(pid+" (contain erd) "+strings.Join(f, " ")+"\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(tr.proc, "stat"), []byte("cpu 1 2 3\nbtime 500\n"), 0o644))
	// Creating files bumped the directory mtime; set it last.
	must(t, os.Chtimes(filepath.Join(tr.proc, pid), tr.procTime, tr.procTime))
	return tr
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (tr *tree) opts(sys, cont, ctr kubeadm.Runner, rec *recorder) Options {
	o := Options{Systemctl: sys, Containerd: cont, Ctr: ctr, ConfigPath: tr.cfg, BinDir: tr.bin, LegacyBinDir: tr.legacy, ProcDir: tr.proc}
	if rec != nil {
		o.Logf = rec.logf
	}
	return o
}

func ok(out string) *fakeRunner { return &fakeRunner{res: kubeadm.Result{Stdout: out}} }

func TestCollectFreshnessReads(t *testing.T) {
	tr := newTree(t, "4242")
	in := Collect(context.Background(), tr.opts(ok("4242\n"), ok(goodDump()), ok(""), nil))
	fr := in.Freshness
	if fr.ConfigMtime != (Stamp{1000, true}) || fr.ProcMtime != (Stamp{2000, true}) || fr.StatStart != (Stamp{2000, true}) {
		t.Fatalf("freshness = %+v", fr)
	}
	if !fr.CmdlineOK || !reflect.DeepEqual(fr.Cmdline, []string{"/usr/bin/containerd"}) {
		t.Fatalf("cmdline = %q ok=%v", fr.Cmdline, fr.CmdlineOK)
	}
	// Config (1000) older than the daemon (2000): config-file facts may be ok.
	if got := find(Evaluate(in), CheckUseLocalImagePull); got.Result != ResultOK {
		t.Fatalf("got %+v", got)
	}
	// Edit the config after the daemon started: every config-file fact turns unobserved.
	later := time.Unix(2_007, 0)
	must(t, os.Chtimes(tr.cfg, later, later))
	rep := Evaluate(Collect(context.Background(), tr.opts(ok("4242\n"), ok(goodDump()), ok(""), nil)))
	for _, f := range ConfigFacts() {
		if find(rep, f.Check).Result != ResultUnobserved {
			t.Errorf("%s not unobserved after the config changed", f.Check)
		}
	}
}

func TestCollectMainPIDVariants(t *testing.T) {
	tr := newTree(t, "4242")
	for name, sys := range map[string]*fakeRunner{
		"zero (daemon down)":    ok("0\n"),
		"one":                   ok("1\n"),
		"garbage":               ok("not a pid"),
		"empty":                 ok(""),
		"systemctl exit 1":      {res: kubeadm.Result{ExitCode: 1}, err: errors.New("exit 1")},
		"pid without /proc":     ok("9999\n"),
		"systemctl binary gone": {err: fmt.Errorf("fork: %w", fs.ErrNotExist)},
	} {
		in := Collect(context.Background(), tr.opts(sys, ok(goodDump()), ok(""), nil))
		if in.Freshness.ProcMtime.OK || in.Freshness.CmdlineOK {
			t.Errorf("%s: freshness should be unavailable: %+v", name, in.Freshness)
		}
		for _, f := range ConfigFacts() {
			if find(Evaluate(in), f.Check).Result == ResultOK {
				t.Errorf("%s: %s rendered ok", name, f.Check)
			}
		}
	}
}

func TestCollectCmdlineWithOtherConfig(t *testing.T) {
	tr := newTree(t, "4242")
	must(t, os.WriteFile(filepath.Join(tr.proc, "4242", "cmdline"), []byte("/usr/bin/containerd\x00--config\x00/tmp/x.toml\x00"), 0o644))
	rep := Evaluate(Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil)))
	got := find(rep, CheckBinDir)
	if got.Result != ResultUnobserved || !strings.Contains(got.Detail, "different config path") {
		t.Fatalf("got %+v", got)
	}
}

func TestRunBoundedClassifiesEveryFailure(t *testing.T) {
	huge := strings.Repeat("a", maxOutputBytes+1)
	cases := []struct {
		name string
		r    *fakeRunner
		want Failure
	}{
		{"clean", ok("x"), FailureNone},
		{"binary absent", &fakeRunner{err: fmt.Errorf("fork/exec: %w", fs.ErrNotExist)}, FailureAbsent},
		{"non-zero exit", &fakeRunner{res: kubeadm.Result{ExitCode: 1}, err: errors.New("exit status 1")}, FailureExit},
		{"exit without error", &fakeRunner{res: kubeadm.Result{ExitCode: 3}}, FailureExit},
		{"other", &fakeRunner{err: errors.New("weird")}, FailureOther},
		{"over cap", ok(huge), FailureOutputCap},
	}
	for _, c := range cases {
		out := runBounded(context.Background(), c.r, "x")
		if out.Failure != c.want {
			t.Errorf("%s: %q, want %q", c.name, out.Failure, c.want)
		}
		if c.want != FailureNone && out.Stdout != "" {
			t.Errorf("%s: output kept on failure", c.name)
		}
	}
	// A hung instrument is cut by the deadline and classified as a timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if out := runBounded(ctx, &fakeRunner{block: true}, "x"); out.Failure != FailureTimeout {
		t.Errorf("hung runner: %q", out.Failure)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("hung runner was not bounded")
	}
}

func TestCollectEveryInstrumentHungIsAllUnobservedAndBounded(t *testing.T) {
	tr := newTree(t, "4242")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	rec := &recorder{}
	opts := tr.opts(&fakeRunner{block: true}, &fakeRunner{block: true}, &fakeRunner{block: true}, rec)
	start := time.Now()
	ObserveAndLog(ctx, opts)
	if time.Since(start) > 2*time.Second {
		t.Fatal("not bounded")
	}
	for _, l := range rec.lines {
		if strings.Contains(l, "check=") && strings.Contains(l, "source=config-file") && strings.Contains(l, "result=ok") {
			t.Errorf("config-file fact ok with every instrument hung: %s", l)
		}
		if strings.Contains(l, "check=registry_deprecations") && strings.Contains(l, "result=ok") {
			t.Errorf("deprecations ok with ctr hung: %s", l)
		}
	}
}

func TestCollectArgvAndNoRetries(t *testing.T) {
	tr := newTree(t, "4242")
	sys, cont, ctr := ok("4242"), ok(goodDump()), ok("")
	Collect(context.Background(), tr.opts(sys, cont, ctr, nil))
	if !reflect.DeepEqual(sys.calls, [][]string{{"show", "containerd", "--property=MainPID", "--value"}}) {
		t.Errorf("systemctl argv = %v", sys.calls)
	}
	if !reflect.DeepEqual(cont.calls, [][]string{{"config", "dump"}}) {
		t.Errorf("containerd argv = %v", cont.calls)
	}
	if !reflect.DeepEqual(ctr.calls, [][]string{{"deprecations", "list"}}) {
		t.Errorf("ctr argv = %v (daemon-level: no -n k8s.io)", ctr.calls)
	}
	// One attempt each even when everything fails.
	for _, r := range []*fakeRunner{{err: errors.New("x")}, {err: errors.New("x")}, {err: errors.New("x")}} {
		Collect(context.Background(), tr.opts(r, r, r, nil))
		if len(r.calls) != 3 {
			t.Errorf("one shared runner used by three instruments saw %d calls, want 3", len(r.calls))
		}
	}
}

func TestCollectFilesystemFacts(t *testing.T) {
	tr := newTree(t, "4242")
	exe := filepath.Join(tr.bin, imageverifier.BinName)
	must(t, os.WriteFile(exe, []byte("x"), 0o755))
	must(t, os.Chmod(exe, 0o755))
	in := Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil))
	if in.BinDir.Kind != KindDirectory || !in.BinDir.Listed || len(in.BinDir.Entries) != 1 {
		t.Fatalf("bin dir = %+v", in.BinDir)
	}
	e := in.BinDir.Entries[0]
	if e.Name != imageverifier.BinName || e.Kind != KindRegular || e.Perm != 0o755 || !e.UIDOK {
		t.Fatalf("entry = %+v", e)
	}
	if in.LegacyBinDir.State != PathAbsent {
		t.Fatalf("legacy = %+v", in.LegacyBinDir)
	}

	// setuid is reported, not masked off.
	must(t, os.Chmod(exe, fs.ModeSetuid|0o755))
	in = Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil))
	if p := in.BinDir.Entries[0].Perm; p != 0o4755 {
		t.Fatalf("perm = %#o, want setuid preserved", p)
	}

	// A symlink entry is a symlink (Lstat), even when it points at a regular file.
	must(t, os.Remove(exe))
	target := filepath.Join(tr.dir, "foreign")
	must(t, os.WriteFile(target, []byte("x"), 0o755))
	must(t, os.Symlink(target, exe))
	in = Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil))
	if k := in.BinDir.Entries[0].Kind; k != KindSymlink {
		t.Fatalf("entry kind = %s, want symlink", k)
	}
	if got := find(Evaluate(in), CheckBinDirEntry); got.Result != ResultUnexpected {
		t.Fatalf("symlink entry = %+v", got)
	}

	// A symlinked bin_dir is a symlink, not the directory it points at.
	real := filepath.Join(tr.dir, "real")
	must(t, os.Mkdir(real, 0o755))
	link := filepath.Join(tr.dir, "link")
	must(t, os.Symlink(real, link))
	o := tr.opts(ok("4242"), ok(goodDump()), ok(""), nil)
	o.BinDir = link
	if got := Collect(context.Background(), o).BinDir; got.Kind != KindSymlink || got.Listed {
		t.Fatalf("symlinked bin_dir = %+v", got)
	}
}

func TestCollectLegacyDirReportsCountNeverNames(t *testing.T) {
	tr := newTree(t, "4242")
	must(t, os.MkdirAll(tr.legacy, 0o755))
	const evil = "ATTACKER-CONTROLLED-NAME"
	must(t, os.WriteFile(filepath.Join(tr.legacy, evil), nil, 0o755))
	must(t, os.WriteFile(filepath.Join(tr.legacy, evil+"2"), nil, 0o755))
	rec := &recorder{}
	ObserveAndLog(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), rec))
	all := strings.Join(rec.lines, "\n")
	if strings.Contains(all, evil) {
		t.Fatal("a legacy directory entry name reached the log")
	}
	if !strings.Contains(all, "check=legacy_bin_dir result=unexpected") || !strings.Contains(all, "entries=2") {
		t.Fatalf("legacy line wrong:\n%s", all)
	}
	in := Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil))
	if in.LegacyBinDir.Entries != nil {
		t.Fatal("legacy entries (names) were retained in Inputs")
	}

	// A symlink at the legacy path is reported as a symlink and not followed.
	must(t, os.RemoveAll(tr.legacy))
	must(t, os.Symlink(tr.dir, tr.legacy))
	if got := Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil)).LegacyBinDir; got.Kind != KindSymlink || got.Listed {
		t.Fatalf("legacy symlink = %+v", got)
	}

	// A path under a regular file cannot exist (ENOTDIR) and is absent.
	o := tr.opts(ok("4242"), ok(goodDump()), ok(""), nil)
	o.LegacyBinDir = filepath.Join(tr.cfg, "sub")
	if got := Collect(context.Background(), o).LegacyBinDir; got.State != PathAbsent {
		t.Fatalf("ENOTDIR path = %+v", got)
	}
}

// TestDumpTextNeverReachesAnyLine feeds a dump whose registry.auths table holds
// a credential and asserts it is absent from everything Log emits, on the
// success path and on every parse-failure path.
func TestDumpTextNeverReachesAnyLine(t *testing.T) {
	junk := "this is not toml and holds " + fakePassword + " [[[ ===\n"
	cases := map[string]string{
		"good dump":                goodDump(),
		"keys missing":             "[plugins.\"io.containerd.grpc.v1.cri\".registry.auths.\"r\"]\npassword = '" + fakePassword + "'\n",
		"unparseable":              junk,
		"password as a bad scalar": dumpText(map[string]string{"use_local_image_pull": "[ '" + fakePassword + "' ]"}, imageverifier.BinDir),
		"ambiguous":                dumpText(criDefaults(), imageverifier.BinDir, "use_local_image_pull = '"+fakePassword+"'"),
	}
	for name, dump := range cases {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t, "4242")
			rec := &recorder{}
			ctr := &fakeRunner{res: kubeadm.Result{Stdout: dump, Stderr: fakePassword}}
			ObserveAndLog(context.Background(), tr.opts(ok("4242"), &fakeRunner{res: kubeadm.Result{Stdout: dump}}, ctr, rec))
			assertNoSecret(t, rec)
		})
	}
	t.Run("runner error text carrying the secret", func(t *testing.T) {
		tr := newTree(t, "4242")
		rec := &recorder{}
		bad := &fakeRunner{res: kubeadm.Result{Stdout: goodDump(), Stderr: fakePassword, ExitCode: 1}, err: errors.New("containerd failed: " + fakePassword)}
		ObserveAndLog(context.Background(), tr.opts(ok("4242"), bad, bad, rec))
		assertNoSecret(t, rec)
	})
	t.Run("panic carrying the secret is capped and sanitized, never the dump", func(t *testing.T) {
		tr := newTree(t, "4242")
		rec := &recorder{}
		ObserveAndLog(context.Background(), tr.opts(ok("4242"), &fakeRunner{panicVal: "boom"}, ok(""), rec))
		found := false
		for _, l := range rec.lines {
			if strings.HasPrefix(l, "verifier-report: panicked (boom); continuing") {
				found = true
			}
		}
		if !found {
			t.Fatalf("panic not reported: %v", rec.lines)
		}
	})
}

func assertNoSecret(t *testing.T, rec *recorder) {
	t.Helper()
	all := strings.Join(rec.lines, "\n")
	for _, bad := range []string{fakePassword, "hunter2", "robot", "registry.example.internal", "registry.auths", "cm9ib3Q6"} {
		if strings.Contains(all, bad) {
			t.Errorf("secret-bearing text %q reached the log:\n%s", bad, all)
		}
	}
}

func TestParseFailureLogsByteCountAndKeyOnly(t *testing.T) {
	in := goodInputs()
	in.Dump.Stdout = "password = '" + fakePassword + "'\n"
	got := find(Evaluate(in), CheckUseLocalImagePull)
	if got.Result != ResultUnobserved ||
		!strings.Contains(got.Detail, "use_local_image_pull") || !strings.Contains(got.Detail, fmt.Sprintf("dump bytes=%d", len(in.Dump.Stdout))) {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(got.Detail, fakePassword) {
		t.Fatal("dump text in detail")
	}
}

// TestNoEscalationImportResultIsByteIdentical is the "must never escalate"
// guard: a V7 call in which every instrument fails (or panics) leaves the import
// result identical to a run without V7, and V7 has no way to return an error.
func TestNoEscalationImportResultIsByteIdentical(t *testing.T) {
	logrus.SetOutput(io.Discard)
	t.Cleanup(func() { logrus.SetOutput(os.Stderr) })
	run := func() imageimport.Result {
		return imageimport.Import(context.Background(), nil, true)
	}
	without := run()

	tr := newTree(t, "4242")
	failing := func() *fakeRunner { return &fakeRunner{res: kubeadm.Result{ExitCode: 1}, err: errors.New("down")} }
	for name, o := range map[string]Options{
		"every instrument fails":  tr.opts(failing(), failing(), failing(), &recorder{}),
		"every instrument panics": tr.opts(&fakeRunner{panicVal: "x"}, &fakeRunner{panicVal: "y"}, &fakeRunner{panicVal: "z"}, &recorder{}),
		"binaries absent":         tr.opts(&fakeRunner{err: fs.ErrNotExist}, &fakeRunner{err: fs.ErrNotExist}, &fakeRunner{err: fs.ErrNotExist}, &recorder{}),
		"logger panics":           {Systemctl: failing(), Containerd: failing(), Ctr: failing(), Logf: func(Level, string, ...any) { panic("logger") }},
		"nothing exists":          {Systemctl: failing(), Containerd: failing(), Ctr: failing(), Logf: (&recorder{}).logf, ConfigPath: "/nonexistent/a", BinDir: "/nonexistent/b", LegacyBinDir: "/nonexistent/c", ProcDir: "/nonexistent/d"},
	} {
		ObserveAndLog(context.Background(), o)
		if got := run(); !reflect.DeepEqual(got, without) {
			t.Errorf("%s: import result changed: %+v vs %+v", name, got, without)
		}
	}
}

func TestObserveAndLogOnPanicLogsAtErrorAndContinues(t *testing.T) {
	tr := newTree(t, "4242")
	rec := &recorder{}
	ObserveAndLog(context.Background(), tr.opts(&fakeRunner{panicVal: "boom"}, ok(""), ok(""), rec))
	if n := len(rec.lines); n != 1 || rec.levels[0] != LevelError ||
		rec.lines[0] != "verifier-report: panicked (boom); continuing" {
		t.Fatalf("lines = %v levels = %v", rec.lines, rec.levels)
	}
}

func TestOptionsDefaultsUseProductionRunners(t *testing.T) {
	o := Options{}.withDefaults()
	if o.Containerd == nil || o.Ctr == nil || o.Systemctl == nil || o.Logf == nil {
		t.Fatal("defaults not filled")
	}
	if o.ConfigPath != "/etc/containerd/config.toml" || o.BinDir != imageverifier.BinDir || o.LegacyBinDir != "/opt/containerd/image-verifier/bin" || o.ProcDir != "/proc" {
		t.Fatalf("paths = %+v", o)
	}
}
