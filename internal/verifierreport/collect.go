package verifierreport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

const (
	// ExecTimeout is the hard deadline of each exec and TotalBudget the one for
	// the whole report. Anything cut by either bound is unobserved.
	ExecTimeout = 5 * time.Second
	TotalBudget = 15 * time.Second

	// maxOutputBytes caps accepted exec output; larger output is discarded as
	// FailureOutputCap. A real dump is about 10 KiB.
	maxOutputBytes = 1 << 20
	// maxProcFileBytes caps each /proc read.
	maxProcFileBytes = 64 << 10

	// userHZ is the kernel's USER_HZ, the unit of /proc/<pid>/stat starttime. It
	// is a fixed userspace ABI constant (100) on Linux.
	userHZ = 100
)

// Options configures a run. The zero value is production: the real runners,
// the real paths, and logrus.
type Options struct {
	Containerd kubeadm.Runner
	Ctr        kubeadm.Runner
	Systemctl  kubeadm.Runner
	Logf       Logf

	// Path overrides exist so Collect can be tested against a temp tree.
	ConfigPath   string
	BinDir       string
	LegacyBinDir string
	// RefConfigPath is the image's reference copy of the containerd config.
	RefConfigPath string
	ProcDir       string
}

func (o Options) withDefaults() Options {
	if o.Containerd == nil {
		o.Containerd = kubeadm.ContainerdRunner()
	}
	if o.Ctr == nil {
		// CtrRunner's empty environment matters: CONTAINERD_ADDRESS could
		// otherwise point this query at an attacker's socket.
		o.Ctr = kubeadm.CtrRunner()
	}
	if o.Systemctl == nil {
		o.Systemctl = kubeadm.SystemctlRunner()
	}
	if o.Logf == nil {
		o.Logf = logrusLogf
	}
	if o.ConfigPath == "" {
		o.ConfigPath = ConfigPath
	}
	if o.BinDir == "" {
		o.BinDir = imageverifier.BinDir
	}
	if o.RefConfigPath == "" {
		o.RefConfigPath = ReferenceConfigPath
	}
	if o.LegacyBinDir == "" {
		o.LegacyBinDir = LegacyBinDir
	}
	if o.ProcDir == "" {
		o.ProcDir = "/proc"
	}
	return o
}

func logrusLogf(level Level, format string, args ...any) {
	switch level {
	case LevelError:
		logrus.Errorf(format, args...)
	case LevelWarn:
		logrus.Warnf(format, args...)
	default:
		logrus.Infof(format, args...)
	}
}

// ObserveAndLog is the single call from the import-images command. It
// collects, evaluates and logs, and it MUST NOT escalate: it returns nothing,
// never retries or sleeps, is bounded by TotalBudget, and recovers any panic.
// A self-report that can fail a boot is a worse bug than the one it reports.
func ObserveAndLog(ctx context.Context, opts Options) {
	defer func() {
		if r := recover(); r != nil {
			// Same reasoning as the verifier's own guard. The value is
			// sanitized and capped because it is formatted from a panic.
			defer func() { _ = recover() }()
			opts.Logf(LevelError, "verifier-report: panicked (%v); continuing", safeValue(fmt.Sprint(r)))
		}
	}()
	opts = opts.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, TotalBudget)
	defer cancel()
	Log(Evaluate(Collect(ctx, opts)), opts.Logf)
}

// Collect gathers the observations: three bounded execs (systemctl for
// MainPID, containerd config dump, ctr deprecations list), the freshness reads,
// and two directory reads. One attempt each, no retries. It cannot return an
// error: every failure is recorded in Inputs and rendered unobserved.
func Collect(ctx context.Context, opts Options) Inputs {
	opts = opts.withDefaults()
	var in Inputs
	// ORDER MATTERS: the dump is taken BEFORE the freshness reads. The config
	// mtime must be sampled at or after the dump, so any write that could have
	// influenced the dump has mtime >= the sample time > the daemon's start and
	// the freshness gate closes. Sampling the mtime first would let a write
	// landing between the two reads appear in the dump but not in the mtime, and
	// the gate would pass on a config the running daemon predates. Do not swap.
	in.Dump = runBounded(ctx, opts.Containerd, "config", "dump")
	// The content reads sit here, AFTER the dump and BEFORE collectFreshness,
	// so the ordering invariant above extends to them: the config mtime is
	// still sampled at or after every reading a write could have influenced.
	in.ConfigContent = collectConfigContent(ctx, opts.ConfigPath, opts.RefConfigPath)
	in.Freshness = collectFreshness(ctx, opts)
	// Set here, not inside collectFreshness, so every early return in there
	// still gets a Now: the clock reading must be the last one taken.
	in.Freshness.Now = sampleNow()
	in.Deprecations = runBounded(ctx, opts.Ctr, "deprecations", "list")
	// Directory reads are bounded like every other filesystem observation
	// (R-20-A3-4): a hung mount at either path is unobserved, never a stall.
	in.BinDir = boundFS(ctx, opts.BinDir, DirFact{State: PathUnobservable},
		func() DirFact { return lstatDir(opts.BinDir, true) })
	in.LegacyBinDir = boundFS(ctx, opts.LegacyBinDir, DirFact{State: PathUnobservable},
		func() DirFact { return lstatDir(opts.LegacyBinDir, false) })
	return in
}

// runAbandonGrace is how long runBounded waits past ExecTimeout for the
// runner to return on its own before abandoning it. A runner that honors its
// context returns well inside it, so its failure is still classified normally.
const runAbandonGrace = time.Second

// runBounded runs one command under ExecTimeout and reduces the outcome to
// the output (only on a clean exit 0 within the size cap) or a Failure. The
// runner's error text is intentionally dropped here.
//
// The Run is abandoned, not waited for, if it has not returned by ExecTimeout
// plus runAbandonGrace. exec.Cmd.Wait calls Process.Wait BEFORE it looks at the
// context or WaitDelay, so a child stuck in D state -- containerd config dump
// re-reading a config on a hung mount, for one (MEASURED) -- makes Run block
// forever whatever its context says, even after watchCtx has sent SIGKILL.
// The pattern is boundFS's: a buffered channel so an abandoned goroutine never
// blocks on its send, the runner read into a local before the goroutine
// starts, no run at all on an already-expired context, and a panic carried
// back and re-raised here. Nothing the abandoned Run does later can reach a
// line: the three commands are read-only and ExecRunner.Run never logs.
func runBounded(ctx context.Context, r kubeadm.Runner, args ...string) ExecOutput {
	if ctx.Err() != nil {
		return ExecOutput{Failure: FailureTimeout}
	}
	ectx, cancel := context.WithTimeout(ctx, ExecTimeout)
	defer cancel()
	type result struct {
		res      kubeadm.Result
		err      error
		panicked bool
		p        any
	}
	ch := make(chan result, 1)
	runner := r
	go func() {
		defer func() {
			if p := recover(); p != nil {
				ch <- result{panicked: true, p: p}
			}
		}()
		res, err := runner.Run(ectx, args...)
		ch <- result{res: res, err: err}
	}()
	var out result
	select {
	case out = <-ch:
	case <-ectx.Done():
		t := time.NewTimer(runAbandonGrace)
		defer t.Stop()
		select {
		case out = <-ch:
		case <-t.C:
			return ExecOutput{Failure: FailureTimeout}
		}
	}
	if out.panicked {
		panic(out.p)
	}
	res, err := out.res, out.err
	if err != nil {
		switch {
		case ectx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
			return ExecOutput{Failure: FailureTimeout}
		case errors.Is(err, fs.ErrNotExist):
			return ExecOutput{Failure: FailureAbsent}
		case res.ExitCode != 0:
			return ExecOutput{Failure: FailureExit}
		}
		return ExecOutput{Failure: FailureOther}
	}
	if res.ExitCode != 0 {
		return ExecOutput{Failure: FailureExit}
	}
	if len(res.Stdout) > maxOutputBytes {
		return ExecOutput{Failure: FailureOutputCap}
	}
	return ExecOutput{Stdout: res.Stdout, Failure: FailureNone}
}

func collectFreshness(ctx context.Context, o Options) Freshness {
	var fr Freshness
	// Bounded: this stats the same path as the content read, so bounding only
	// the read would move the hang here rather than remove it (R-20-A3-4). A
	// timeout is a missing mtime, which closes the freshness gate.
	fr.ConfigMtime = boundFS(ctx, o.ConfigPath, Stamp{}, func() Stamp { return configMtime(o.ConfigPath) })

	out := runBounded(ctx, o.Systemctl, "show", "containerd", "--property=MainPID", "--value")
	if out.Failure != FailureNone {
		return fr
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(out.Stdout), 10, 32)
	if err != nil || pid <= 1 {
		return fr // MainPID=0 means no main process.
	}
	pdir := filepath.Join(o.ProcDir, strconv.FormatUint(pid, 10))

	// The /proc reads are bounded as one observation. procfs does not hang on
	// its own, but ProcDir is a path like any other and root can mount over
	// it. A timeout leaves all three unset, so daemonStart has nothing and the
	// gate closes.
	p := boundFS(ctx, pdir, procFacts{}, func() procFacts { return readProcFacts(o.ProcDir, pdir) })
	fr.ProcMtime, fr.StatStart, fr.Cmdline, fr.CmdlineOK = p.mtime, p.start, p.cmdline, p.cmdlineOK
	return fr
}

// procFacts is the /proc portion of Freshness, carried through boundFS.
type procFacts struct {
	mtime, start Stamp
	cmdline      []string
	cmdlineOK    bool
}

func readProcFacts(procDir, pdir string) procFacts {
	var p procFacts
	if fi, err := os.Stat(pdir); err == nil {
		p.mtime = Stamp{Unix: fi.ModTime().Unix(), OK: true}
	}
	p.start = statStart(procDir, pdir)
	if b, ok := readCapped(filepath.Join(pdir, "cmdline")); ok {
		p.cmdline, p.cmdlineOK = splitCmdline(b), true
	}
	return p
}

// sampleNow reads the wall clock for Freshness.Now. It is called LAST, after the
// config mtime, so Now is as late as possible: the only use of it is the test
// ConfigMtime > Now, and a later Now makes that test harder to satisfy. Sampling
// earlier would let the gate call an mtime "in the future" when the clock had
// simply not been read yet. Fails toward not claiming.
func sampleNow() Stamp {
	return Stamp{Unix: time.Now().Unix(), OK: true}
}

// configMtime returns the newer of the path's own and its target's mtime, so a
// replaced symlink or a rewritten target both count.
func configMtime(path string) Stamp {
	var s Stamp
	for _, stat := range []func(string) (fs.FileInfo, error){os.Lstat, os.Stat} {
		fi, err := stat(path)
		if err != nil {
			return Stamp{}
		}
		if t := fi.ModTime().Unix(); !s.OK || t > s.Unix {
			s = Stamp{Unix: t, OK: true}
		}
	}
	return s
}

// statStart derives the process start time as btime + starttime/USER_HZ.
func statStart(procDir, pdir string) Stamp {
	st, ok := readCapped(filepath.Join(pdir, "stat"))
	if !ok {
		return Stamp{}
	}
	// comm is parenthesized and may contain spaces: split after the last ')'.
	s := string(st)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return Stamp{}
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 { // starttime is field 22; fields here start at field 3
		return Stamp{}
	}
	ticks, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return Stamp{}
	}
	bt, ok := readCapped(filepath.Join(procDir, "stat"))
	if !ok {
		return Stamp{}
	}
	for _, line := range strings.Split(string(bt), "\n") {
		if v, found := strings.CutPrefix(line, "btime "); found {
			b, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return Stamp{}
			}
			return Stamp{Unix: b + int64(ticks/userHZ), OK: true}
		}
	}
	return Stamp{}
}

func readCapped(path string) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxProcFileBytes))
	if err != nil {
		return nil, false
	}
	return b, true
}

func splitCmdline(b []byte) []string {
	s := strings.TrimRight(string(b), "\x00")
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "\x00")
}

func kindOf(m fs.FileMode) Kind {
	switch {
	case m&fs.ModeSymlink != 0:
		return KindSymlink
	case m.IsDir():
		return KindDirectory
	case m.IsRegular():
		return KindRegular
	}
	return KindOther
}

func permOf(m fs.FileMode) uint32 {
	p := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		p |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		p |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		p |= 0o1000
	}
	return p
}

// lstatDir Lstats path (never following a final symlink) and, if it is a
// directory, lists it. With full=true each entry is Lstat'ed individually; with
// full=false only the count is kept and no name is retained.
func lstatDir(path string, full bool) DirFact {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscallENOTDIR):
		return DirFact{State: PathAbsent}
	case err != nil:
		return DirFact{State: PathUnobservable}
	}
	d := DirFact{State: PathPresent, Kind: kindOf(fi.Mode())}
	if d.Kind != KindDirectory {
		return d
	}
	ents, err := os.ReadDir(path)
	if err != nil {
		return d
	}
	d.Listed, d.Count = true, len(ents)
	if !full {
		return d
	}
	for _, e := range ents {
		ef := EntryFact{Name: e.Name(), State: PathUnobservable}
		if efi, err := os.Lstat(filepath.Join(path, e.Name())); err == nil {
			ef.State, ef.Kind, ef.Perm = PathPresent, kindOf(efi.Mode()), permOf(efi.Mode())
			ef.UID, ef.UIDOK = ownerUID(efi)
		}
		d.Entries = append(d.Entries, ef)
	}
	return d
}
