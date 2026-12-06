package verifierreport

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
)

// Failure classifies why an instrument produced no usable output. It is a
// closed enum on purpose: the instrument's own error text (which can embed
// stderr, and for the dump may sit next to secrets) is dropped inside Collect
// and can never reach a line.
type Failure string

const (
	// FailureNotRun is the zero value: nothing was run or nothing was recorded.
	// It must never read as success, so an Inputs{} renders no ok finding.
	FailureNotRun Failure = ""
	// FailureNone is set explicitly, only by a clean exit 0 within bounds.
	FailureNone      Failure = "none"
	FailureAbsent    Failure = "binary-absent"
	FailureTimeout   Failure = "timeout"
	FailureExit      Failure = "non-zero-exit"
	FailureOutputCap Failure = "output-over-cap"
	FailureOther     Failure = "other"
)

// ExecOutput is what one exec produced. Stdout is meaningful only when
// Failure is FailureNone, i.e. the command exited 0 within its bounds.
//
// SECURITY: for the dump, Stdout is secret-bearing. It is read by Evaluate to
// extract the requested scalars and is never copied into a Report.
type ExecOutput struct {
	Stdout  string
	Failure Failure
}

// Stamp is an epoch-seconds reading that may be unavailable.
type Stamp struct {
	Unix int64
	OK   bool
}

// Freshness is everything needed to decide whether the dump describes the
// running daemon (see the package doc and measurement 2).
type Freshness struct {
	// ConfigMtime is the newest mtime of /etc/containerd/config.toml.
	ConfigMtime Stamp
	// ProcMtime is the mtime of /proc/<MainPID>, which equals the process start
	// time when the inode was instantiated at start.
	ProcMtime Stamp
	// StatStart is the start time derived from /proc/<pid>/stat and btime. It
	// can only LOWER the estimate of the daemon's start (see daemonStart): a
	// /proc/<pid> inode that was instantiated late would otherwise hide a config
	// edit made after the real start.
	StatStart Stamp
	// Cmdline is /proc/<pid>/cmdline split on NUL.
	Cmdline   []string
	CmdlineOK bool
}

// PathState says whether Lstat found the path.
type PathState string

const (
	PathPresent      PathState = "present"
	PathAbsent       PathState = "absent"
	PathUnobservable PathState = "unobservable"
)

// Kind is the Lstat file type.
type Kind string

const (
	KindRegular   Kind = "regular"
	KindDirectory Kind = "directory"
	KindSymlink   Kind = "symlink"
	KindOther     Kind = "other"
)

// EntryFact is one directory entry as Lstat saw it.
type EntryFact struct {
	Name  string
	State PathState
	Kind  Kind
	UID   uint32
	UIDOK bool
	// Perm holds the permission bits plus setuid, setgid and sticky (07777).
	Perm uint32
}

// DirFact is an Lstat of a directory path plus, when it is a directory, its
// listing. For the legacy directory only Count is filled: names there are
// attacker-controlled text and are never read into the report.
type DirFact struct {
	State PathState
	Kind  Kind
	// Listed is false when the directory could not be read.
	Listed  bool
	Entries []EntryFact
	Count   int
}

// Inputs is everything Evaluate looks at. Filesystem facts are struct values,
// not paths, so a test that is not root can still model a root-owned 0755 file.
type Inputs struct {
	Dump         ExecOutput
	Deprecations ExecOutput
	Freshness    Freshness
	BinDir       DirFact
	LegacyBinDir DirFact
}

// Finding is one observation: exactly the six fields every line carries.
type Finding struct {
	Check    Check
	Result   Result
	Source   Source
	Observed string
	Want     string
	Detail   string
	// Caveat is a fixed, mandatory qualifier that Log appends to the detail
	// AFTER capping it, so the 256-byte cap on variable text can never cut it.
	Caveat string
}

// Summary tallies the findings and records instrument health.
type Summary struct {
	Facts, OK, Unexpected, Unobserved int
	// Dump and Deprecations are "ok" or "failed": whether the instrument ran,
	// not what it said.
	Dump, Deprecations string
}

// Report is the evaluated observation set. It holds no instrument output.
type Report struct {
	Findings []Finding
	Summary  Summary
}

// Level returns the severity a finding is logged at.
func (f Finding) Level() Level {
	switch f.Result {
	case ResultOK:
		return LevelInfo
	case ResultUnexpected:
		return LevelError
	default:
		return LevelWarn
	}
}

// Level returns the severity of the summary line.
func (s Summary) Level() Level {
	switch {
	case s.Unexpected > 0:
		return LevelError
	case s.Unobserved > 0:
		return LevelWarn
	}
	return LevelInfo
}

// UseLocalImagePullCaveat is appended to EVERY rendering of that check. The key
// reads false both when the image-pull path is the transfer service and when a
// fallback has routed CRI pulls to the legacy puller; only the first consults
// a verifier.
const UseLocalImagePullCaveat = "this key also reads false when one of containerd's image-pull " +
	"fallback conditions has routed CRI pulls to the legacy puller, which consults no verifier; " +
	"it does not show that the verifier was consulted"

const (
	deprecationMirrors = "io.containerd.deprecation/cri-registry-mirrors"
	deprecationConfigs = "io.containerd.deprecation/cri-registry-configs"
	deprecationAuths   = "io.containerd.deprecation/cri-registry-auths"
)

// Evaluate turns observations into a Report. It is pure: no I/O, no clock, no
// logging. It never draws a conclusion across facts; each Finding depends only
// on the inputs of its own instrument (config-file facts also share the one
// freshness gate, which can only DOWNGRADE them to unobserved).
func Evaluate(in Inputs) Report {
	gateOK, gateDetail := configGate(in)

	var fs []Finding
	for _, f := range configFacts {
		if f.Check == CheckUseLocalImagePull {
			// bin_dir_entry sits between bin_dir and use_local_image_pull.
			fs = append(fs, evalBinDirEntry(in.BinDir))
		}
		fs = append(fs, evalConfigFact(f, in, gateOK, gateDetail))
	}
	fs = append(fs, evalPluginNotDisabled(in, gateOK, gateDetail))
	fs = append(fs, evalDeprecations(in.Deprecations), evalLegacy(in.LegacyBinDir))

	for i := range fs {
		if fs[i].Check == CheckUseLocalImagePull {
			fs[i].Caveat = UseLocalImagePullCaveat
		}
	}

	sum := Summary{Facts: len(fs), Dump: instrument(in.Dump), Deprecations: instrument(in.Deprecations)}
	for _, f := range fs {
		switch f.Result {
		case ResultOK:
			sum.OK++
		case ResultUnexpected:
			sum.Unexpected++
		default:
			sum.Unobserved++
		}
	}
	return Report{Findings: fs, Summary: sum}
}

func instrument(o ExecOutput) string {
	if o.Failure == FailureNone {
		return "ok"
	}
	return "failed"
}

// failureDetail turns an instrument failure into a fixed literal.
func failureDetail(what string, f Failure) string {
	switch f {
	case FailureAbsent:
		return what + " binary is absent"
	case FailureTimeout:
		return what + " did not finish within its bound"
	case FailureExit:
		return what + " exited non-zero"
	case FailureOutputCap:
		return what + " output exceeded the size cap and was discarded"
	default:
		return what + " could not be run"
	}
}

// configGate decides whether config-file facts may be rendered from the dump at
// all. It returns ok=false with the detail every config-file fact then carries.
func configGate(in Inputs) (bool, string) {
	if in.Dump.Failure != FailureNone {
		return false, failureDetail("containerd config dump", in.Dump.Failure)
	}
	fr := in.Freshness
	start, startOK := daemonStart(fr)
	if !fr.ConfigMtime.OK || !startOK {
		return false, "config mtime or containerd start time is unavailable, so the dump cannot be tied to the running daemon"
	}
	if !fr.CmdlineOK {
		return false, "the containerd command line is unreadable, so a different config path cannot be ruled out"
	}
	if p, present := configArg(fr.Cmdline); present && filepath.Clean(p) != ConfigPath {
		return false, "the daemon was started with a different config path, so " + ConfigPath + " does not describe it"
	}
	// >= rather than >: second resolution cannot order a write and a start that
	// share a second, and doubt must not render ok.
	if fr.ConfigMtime.Unix >= start {
		// The verdict is the same either way -- unobserved, never ok -- but the
		// REASON must not accuse anyone. A node whose clock was wrong at boot
		// reaches here with nothing edited, and the plain text below would have
		// the report assert, nine times at warning, that containerd's config was
		// changed during boot: a false security-relevant alarm.
		if d, moved := startEstimatesDisagree(fr); moved {
			return false, fmt.Sprintf("the two independent estimates of containerd's start disagree by about %d "+
				"seconds (the wall clock moved during this boot, or the /proc entry was instantiated late), so the "+
				"config mtime cannot be ordered against the daemon's start; this is NOT evidence that the config "+
				"was edited", d)
		}
		return false, "the config changed after containerd started (or in the same second), so the dump does not describe the running daemon"
	}
	return true, ""
}

// startEstimateSlack is how far the two independent estimates of containerd's
// start may differ on a healthy boot: statStart truncates to whole USER_HZ ticks,
// and the /proc/<pid> inode can be instantiated a moment after the process starts.
// Measured on two healthy boots of a real node, the two agreed exactly.
const startEstimateSlack = 5

// startEstimatesDisagree reports whether the two start estimates differ by more
// than the slack. It deliberately does NOT decide why, because two different
// causes produce it and the report must not assert the one it cannot see:
//
//   - The wall clock moved. The estimates are stamped against DIFFERENT clocks:
//     /proc/<pid> mtime is fixed at the clock as it read when the daemon started,
//     while btime (and so statStart) is recomputed by the kernel against the
//     CURRENT clock, so an NTP step after the daemon started makes them diverge by
//     the size of the step. Measured on a node booted with its RTC 35 days behind:
//     proc mtime read 2026-11-01 00:00:24, statStart read 2026-12-06 13:53:54.
//   - The /proc/<pid> inode was instantiated late, which is the same case
//     daemonStart already guards by taking the minimum of the two.
//
// Either way the consequence is identical and is all the detail claims: no mtime
// on the box can be ordered against the daemon's start on this boot.
func startEstimatesDisagree(fr Freshness) (int64, bool) {
	if !fr.ProcMtime.OK || !fr.StatStart.OK {
		return 0, false
	}
	d := fr.ProcMtime.Unix - fr.StatStart.Unix
	if d < 0 {
		d = -d
	}
	return d, d > startEstimateSlack
}

// daemonStart returns the earliest estimate of the daemon's start time. Both
// estimates can only be late, never early, relative to a real start, so the
// minimum is the one that cannot hide a later config edit.
func daemonStart(fr Freshness) (int64, bool) {
	if !fr.ProcMtime.OK {
		return 0, false
	}
	start := fr.ProcMtime.Unix
	if fr.StatStart.OK && fr.StatStart.Unix < start {
		start = fr.StatStart.Unix
	}
	return start, true
}

// configArg returns the value of the last --config / -config / -c in argv
// (argv[0] excluded) and whether one was present. A flag with no value yields
// "", which never equals the default path.
func configArg(argv []string) (path string, present bool) {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		for _, name := range []string{"--config", "-config", "-c"} {
			switch {
			case a == name:
				present, path = true, ""
				if i+1 < len(argv) {
					path = argv[i+1]
					i++
				}
			case strings.HasPrefix(a, name+"="):
				present, path = true, strings.TrimPrefix(a, name+"=")
			default:
				continue
			}
			break
		}
	}
	return path, present
}

func evalConfigFact(f ConfigFact, in Inputs, gateOK bool, gateDetail string) Finding {
	out := Finding{Check: f.Check, Source: SourceConfigFile, Want: f.Want, Result: ResultUnobserved}
	if !gateOK {
		out.Detail = gateDetail
		return out
	}
	val, st := LookupKey(in.Dump.Stdout, f.Table, f.Key)
	switch st {
	case LookupFound:
		out.Observed = val
		if val == f.Want {
			out.Result = ResultOK
		} else {
			out.Result = ResultUnexpected
			out.Detail = "the value in " + f.Table + " differs from the expected one"
		}
	case LookupAbsent:
		out.Detail = fmt.Sprintf("key %s was not found in its table %s (dump bytes=%d); an absent key is not read as its default",
			f.Key, f.Table, len(in.Dump.Stdout))
	case LookupAmbiguous:
		out.Detail = fmt.Sprintf("key %s is ambiguous: more than one occurrence in its table %s (dump bytes=%d)",
			f.Key, f.Table, len(in.Dump.Stdout))
	default:
		out.Detail = fmt.Sprintf("key %s in table %s has a value that is not a recognized scalar (dump bytes=%d)",
			f.Key, f.Table, len(in.Dump.Stdout))
	}
	return out
}

func evalPluginNotDisabled(in Inputs, gateOK bool, gateDetail string) Finding {
	out := Finding{
		Check: CheckVerifierPluginNotDisabled, Source: SourceConfigFile,
		Want: "not-listed", Result: ResultUnobserved,
	}
	if !gateOK {
		out.Detail = gateDetail
		return out
	}
	listed, st := RootArrayContains(in.Dump.Stdout, DisabledPluginsKey, VerifierPluginID)
	switch st {
	case LookupFound:
		if listed {
			out.Result, out.Observed = ResultUnexpected, "listed"
			out.Detail = "containerd is configured not to load the image-verifier plugin at all, so no verifier runs on any pull"
			return out
		}
		out.Result, out.Observed = ResultOK, "not-listed"
		out.Detail = "the top-level " + DisabledPluginsKey + " array does not name the image-verifier plugin"
	case LookupAbsent:
		out.Detail = fmt.Sprintf("top-level key %s was not found (dump bytes=%d); an absent key is not read as its default",
			DisabledPluginsKey, len(in.Dump.Stdout))
	default:
		out.Detail = fmt.Sprintf("top-level key %s is ambiguous or not a recognized array of strings (dump bytes=%d)",
			DisabledPluginsKey, len(in.Dump.Stdout))
	}
	return out
}

func evalDeprecations(o ExecOutput) Finding {
	out := Finding{
		Check: CheckRegistryDeprecations, Source: SourceDaemon,
		Want: "none-reported", Result: ResultUnobserved,
	}
	if o.Failure != FailureNone {
		out.Detail = failureDetail("ctr deprecations list", o.Failure)
		return out
	}
	// Exit status 0 is established (Failure is none): only now does empty output
	// mean "zero deprecations", because ctr prints zero bytes in that case.
	var hit []string
	for _, d := range []struct{ id, name string }{
		{deprecationMirrors, "cri-registry-mirrors"},
		{deprecationConfigs, "cri-registry-configs"},
		{deprecationAuths, "cri-registry-auths"},
	} {
		if strings.Contains(o.Stdout, d.id) {
			hit = append(hit, d.name)
		}
	}
	if len(hit) == 0 {
		out.Result = ResultOK
		out.Observed = "none-reported"
		out.Detail = "no cri-registry-mirrors/configs/auths deprecation was reported by the running daemon"
		return out
	}
	out.Result = ResultUnexpected
	out.Observed = strings.Join(hit, ",")
	out.Detail = "the running daemon reported a registry deprecation; these registry tables route CRI pulls around any verifier"
	return out
}

func evalLegacy(d DirFact) Finding {
	out := Finding{
		Check: CheckLegacyBinDir, Source: SourceFilesystem,
		Want: "absent", Result: ResultUnobserved,
	}
	switch d.State {
	case PathAbsent:
		out.Result, out.Observed = ResultOK, "absent"
		out.Detail = LegacyBinDir + " does not exist"
	case PathPresent:
		out.Result = ResultUnexpected
		out.Observed = "kind=" + string(d.Kind)
		switch {
		case d.Kind != KindDirectory:
			out.Detail = LegacyBinDir + " exists and is not a directory (not followed)"
		case !d.Listed:
			out.Detail = LegacyBinDir + " exists as a directory and its entry count could not be read"
		case d.Count > 0:
			out.Observed = fmt.Sprintf("kind=directory entries=%d", d.Count)
			out.Detail = LegacyBinDir + " is populated: if config.toml is ever replaced, bin_dir reverts to this " +
				"Kairos-persistent writable path and every entry here would run as root on the next pull after a restart; " +
				"entry names are deliberately not reported"
		default:
			out.Observed = "kind=directory entries=0"
			out.Detail = LegacyBinDir + " exists as an empty directory, a landing site for a root-exec hook"
		}
	default:
		out.Detail = "could not Lstat " + LegacyBinDir
	}
	return out
}

func evalBinDirEntry(d DirFact) Finding {
	out := Finding{
		Check: CheckBinDirEntry, Source: SourceFilesystem, Result: ResultUnobserved,
		Want: fmt.Sprintf("kind=directory entries=1 name=%s kind=regular uid=0 mode=0755", imageverifier.BinName),
	}
	unexpected := func(obs, detail string) Finding {
		out.Result, out.Observed, out.Detail = ResultUnexpected, obs, detail
		return out
	}
	switch d.State {
	case PathAbsent:
		return unexpected("absent", imageverifier.BinDir+" does not exist")
	case PathPresent:
	default:
		out.Detail = "could not Lstat " + imageverifier.BinDir
		return out
	}
	if d.Kind != KindDirectory {
		return unexpected("kind="+string(d.Kind), imageverifier.BinDir+" is not a directory (Lstat; a symlinked bin_dir relocates the whole control)")
	}
	if !d.Listed {
		out.Detail = "could not read the directory " + imageverifier.BinDir
		return out
	}
	if len(d.Entries) != 1 {
		return unexpected(fmt.Sprintf("entries=%d", len(d.Entries)),
			"the directory must hold exactly one entry: containerd runs at most max_verifiers entries in lexical order")
	}
	e := d.Entries[0]
	if e.Name != imageverifier.BinName {
		return unexpected("entries=1 name=other", "the only entry is not the installed verifier (its name is not reported)")
	}
	if e.State != PathPresent {
		out.Detail = "could not Lstat the entry"
		return out
	}
	if !e.UIDOK {
		out.Detail = "the entry's owner is unavailable"
		return out
	}
	obs := fmt.Sprintf("entries=1 kind=%s uid=%d mode=%04o", e.Kind, e.UID, e.Perm)
	switch {
	case e.Kind != KindRegular:
		return unexpected(obs, "the entry is not a regular file (Lstat; exec would follow a symlink)")
	case e.UID != 0:
		return unexpected(obs, "the entry is not owned by uid 0")
	case e.Perm != 0o755:
		return unexpected(obs, "the entry's mode is not exactly 0755 (setuid and setgid included)")
	}
	out.Result, out.Observed = ResultOK, obs
	out.Detail = "the single entry has the installed name, type, owner and mode"
	return out
}
