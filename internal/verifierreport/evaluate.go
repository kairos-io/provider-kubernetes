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
	// Now is the wall clock as Collect read it, sampled AFTER ConfigMtime so a
	// config mtime later than it cannot have been written during this boot by
	// anything reading this clock. It is an INPUT, not a clock call inside
	// Evaluate, which stays pure. It exists only to tell "this box's clock is
	// behind the config's mtime" (a stale RTC, where nothing was edited) apart
	// from "the config really is newer than the daemon" -- a distinction the two
	// start estimates cannot make when both are stamped against the same wrong
	// clock, which is the common case when the report runs before timesyncd
	// steps. It never changes a verdict.
	Now Stamp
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
	// ConfigContent is the content comparison of ConfigPath against
	// ReferenceConfigPath. It feeds ONE line and nothing else: see Report.Config.
	ConfigContent ConfigContent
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
	// Config is the content observation about ConfigPath. It is deliberately
	// NOT a Finding and is NOT counted in Summary.
	//
	// It may never gate, open, downgrade or upgrade any other observation, and
	// it contributes no summary token. A content match says what is on disk
	// NOW; the nine config-file facts need to know what the running daemon
	// PARSED, and those are different questions. The counterexample that
	// settles it: restore the canonical file without restarting containerd and
	// the bytes match, the nine values match the restored file, and the daemon
	// is still running the divergent config it loaded at start. The freshness
	// gate catches that (a fresh mtime closes it); a digest cannot. A bind mount
	// over ConfigPath is worse still -- the on-disk file stays pristine while
	// containerd parsed something else entirely, and that is stable rather than
	// a race. Treating a match as license would be the "manufactures assurance"
	// design ADR-16-A4 rejected.
	Config ConfigObservation
}

// ConfigObservation is the evaluated content reading plus the two digests, so
// the line can carry what was compared.
type ConfigObservation struct {
	Provenance ConfigProvenance
	Detail     string
	// InstalledSHA256 and ReferenceSHA256 are lowercase hex, empty when no read
	// was taken. They are computed here, never read from a file, so there is no
	// attacker-supplied text on this line.
	InstalledSHA256, ReferenceSHA256 string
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

// Evaluate turns observations into a Report. It is pure: no I/O, no logging and
// no clock call of its own (the one clock reading it uses arrives as an input,
// Freshness.Now, sampled by Collect). It never draws a conclusion across facts;
// each Finding depends only on the inputs of its own instrument (config-file
// facts also share the one freshness gate, which can only DOWNGRADE them to
// unobserved).
func Evaluate(in Inputs) Report {
	gateOK, gateDetail, gateCaveat := configGate(in.Dump, in.Freshness)

	var fs []Finding
	for _, f := range configFacts {
		if f.Check == CheckUseLocalImagePull {
			// bin_dir_entry sits between bin_dir and use_local_image_pull.
			fs = append(fs, evalBinDirEntry(in.BinDir))
		}
		fs = append(fs, evalConfigFact(f, in, gateOK, gateDetail, gateCaveat))
	}
	fs = append(fs, evalPluginNotDisabled(in, gateOK, gateDetail, gateCaveat))
	fs = append(fs, evalDeprecations(in.Deprecations), evalLegacy(in.LegacyBinDir))

	for i := range fs {
		if fs[i].Check == CheckUseLocalImagePull {
			// APPEND, never assign: a gate caveat may already be set here, and
			// overwriting it would drop the one qualifier guaranteed to survive
			// the value cap on exactly the fact that carries two.
			fs[i].Caveat = joinCaveats(fs[i].Caveat, UseLocalImagePullCaveat)
		}
	}

	// The content observation is evaluated here but kept OUT of the tally below:
	// it is not a fact, it cannot change one, and it adds no summary token.
	prov, provDetail := provenance(in.ConfigContent)
	cfg := ConfigObservation{
		Provenance:      prov,
		Detail:          provDetail,
		InstalledSHA256: in.ConfigContent.Installed.SHA256,
		ReferenceSHA256: in.ConfigContent.Reference.SHA256,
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
	return Report{Findings: fs, Summary: sum, Config: cfg}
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
// all. It returns ok=false with the detail and the caveat every config-file fact
// then carries. The caveat is returned separately because Log appends it AFTER
// the value cap, which is the only way a fixed qualifier is guaranteed to reach
// the journal intact (see log.go: the detail is capped at maxValueBytes).
// The signature is deliberately NARROW -- the dump and the freshness reads, not
// Inputs -- so the gate structurally cannot see ConfigContent. That is enforced
// by the compiler rather than by a comment, because "a content match means the
// dump describes the daemon" is exactly the false inference Report.Config
// documents, and a future edit must not be able to make it by accident.
func configGate(dump ExecOutput, fr Freshness) (ok bool, detail, caveat string) {
	if dump.Failure != FailureNone {
		return false, failureDetail("containerd config dump", dump.Failure), ""
	}
	start, startOK := daemonStart(fr)
	if !fr.ConfigMtime.OK || !startOK {
		return false, "config mtime or containerd start time is unavailable, so the dump cannot be tied to the running daemon", ""
	}
	if !fr.CmdlineOK {
		return false, "the containerd command line is unreadable, so a different config path cannot be ruled out", ""
	}
	if p, present := configArg(fr.Cmdline); present && filepath.Clean(p) != ConfigPath {
		return false, "the daemon was started with a different config path, so " + ConfigPath + " does not describe it", ""
	}
	// >= rather than >: second resolution cannot order a write and a start that
	// share a second, and doubt must not render ok.
	if fr.ConfigMtime.Unix >= start {
		return false, unorderedDetail(fr), UnorderedCaveat
	}
	return true, "", ""
}

// provenance maps the collected content reading to one of five closed values
// and its fixed detail. It is pure, it reads nothing but ConfigContent, and it
// never returns a value whose text names a cause.
//
// Order matters. The not-regular case is tested FIRST, before the availability
// test that would otherwise swallow it, because it is the one state an
// adversary who can write /etc can induce, and it must not be allowed to land
// in the quieter unavailable bucket.
//
// Every installed-side failure is tested before any reference-side one, so
// unavailable (warn) never describes an installed-side failure: either the
// installed file was read cleanly, or a reference-side fault short-circuited
// the read before the installed file was ever opened (collectConfigContent
// returns after the two Lstats when the reference is absent or not regular).
// unavailable's text asserts NEITHER, and must not be "improved" into a claim
// that the installed file read cleanly -- in the short-circuit case that is
// false, and it is the exonerating form ADR-20-A2 bans (R-20-A3-5). A swap of
// the installed file between the Lstat and the open surfaces as a hash failure
// and is caught below as installed-unreadable.
func provenance(c ConfigContent) (ConfigProvenance, string) {
	if c.Installed.State == PathPresent && c.Installed.Kind != KindRegular {
		return ProvenanceInstalledNotRegular, installedNotRegularDetail
	}
	if c.Installed.State != PathPresent {
		return ProvenanceInstalledUnreadable, installedUnreadableDetail
	}
	if c.Reference.State != PathPresent || c.Reference.Kind != KindRegular {
		return ProvenanceUnavailable, unavailableDetail
	}
	// Unequal sizes settle it without any read having been taken.
	if c.Installed.Size != c.Reference.Size {
		return ProvenanceDiffers, differsDetail
	}
	// An empty digest is "not read", never "no content", so it can never reach a
	// match. Installed side first, for the reason in the function comment.
	if c.Installed.SHA256 == "" || c.Installed.Failure != FailureNone {
		return ProvenanceInstalledUnreadable, installedUnreadableDetail
	}
	if c.Reference.SHA256 == "" || c.Reference.Failure != FailureNone {
		return ProvenanceUnavailable, unavailableDetail
	}
	if c.Installed.SHA256 != c.Reference.SHA256 {
		return ProvenanceDiffers, differsDetail
	}
	return ProvenanceImageBaked, imageBakedDetail
}

// UnorderedCaveat qualifies every gate-closed-by-ordering detail. It is the one
// sentence that must survive the value cap, so Log appends it after the cap.
//
// It states the ambiguity SYMMETRICALLY and deliberately does not tell the
// operator what to rule out. An earlier revision ended the detail with "this is
// NOT evidence that the config was edited", which is false about the finding --
// an mtime at or after the daemon's start IS weak evidence of an edit -- and
// worse, every input that selects such a sentence is root-controllable, so it
// hands an attacker who edits the config and moves the clock a sentence that
// exonerates the edit. The rule this encodes: the report may state ambiguity,
// but must never tell the operator what not to suspect.
const UnorderedCaveat = "this is an ordering observation, not a finding of tampering: " +
	"a wrong or stepped clock and a real edit both produce it"

// unorderedDetail reports WHICH observation left the config mtime unorderable
// against the daemon's start. Every branch states only what was observed; none
// asserts a cause, because the report cannot see one. Ordered most specific
// first.
func unorderedDetail(fr Freshness) string {
	// A config mtime in the future relative to the clock Collect read cannot
	// have been written during this boot. This is the stale-RTC case (an
	// image-baked config mtime days ahead of a node whose clock is behind) and
	// it is the ONLY branch that catches it when the report runs BEFORE the
	// clock is stepped: btime is then computed against the same wrong clock, so
	// both start estimates agree and the disagreement branch below cannot fire.
	// That ordering is at least as likely as the one measured, because the
	// import unit has no ordering against time-sync.target.
	if fr.Now.OK && fr.ConfigMtime.Unix > fr.Now.Unix {
		return fmt.Sprintf("the config mtime is %ds in the future relative to this boot's clock, "+
			"so it cannot be ordered against containerd's start", fr.ConfigMtime.Unix-fr.Now.Unix)
	}
	if d, disagree := startEstimatesDisagree(fr); disagree {
		return fmt.Sprintf("the config mtime is not earlier than containerd's start, and the two independent "+
			"start estimates differ by about %ds, so the two cannot be ordered on this boot", d)
	}
	return "the config mtime is not earlier than containerd's start (or shares its second), " +
		"so the dump does not describe the running daemon"
}

// startEstimateSlackSeconds is how far the two independent estimates of
// containerd's start may differ on a healthy boot: statStart truncates to whole
// USER_HZ ticks, and btime has second granularity. Measured on two healthy boots
// of a real node, the two agreed exactly.
//
// It selects TEXT only; no verdict depends on it, because daemonStart always
// takes the minimum of the two estimates, so a moved clock can only make the
// gate close more often, never render ok.
//
// The justification is BOOT-SCOPED: these margins hold because this report runs
// seconds into boot. If this ever runs outside boot (a reconcile, or V8),
// accumulated slew on a drifting box can exceed it and the branch fires with
// nothing wrong. Re-derive it there (OQ-20-1).
const startEstimateSlackSeconds = 5

// startEstimatesDisagree reports whether the two start estimates differ by more
// than the slack. It deliberately does NOT decide why. Possible causes include a
// wall clock that moved after the daemon started, a /proc/<pid> inode
// instantiated late (the case daemonStart already guards by taking the minimum),
// and a deliberate clock step by someone with CAP_SYS_TIME. The report cannot
// see which, so it reports the divergence and nothing more.
//
// The clock case works because the estimates are stamped against DIFFERENT
// clocks: /proc/<pid> mtime is fixed at the clock as it read when the daemon
// started, while btime (and so statStart) is recomputed by the kernel against
// the CURRENT clock, so a step after the daemon started makes them diverge by the
// size of the step. Measured on a node booted with its RTC 35 days behind: proc
// mtime read 2026-11-01 00:00:24, statStart read 2026-12-06 13:53:54.
//
// Note the limit this implies: when the report runs BEFORE the clock is stepped,
// both estimates come off the same wrong clock and agree, so this returns false
// on exactly the node that is most confused. unorderedDetail's future-mtime
// branch is what covers that ordering.
func startEstimatesDisagree(fr Freshness) (int64, bool) {
	if !fr.ProcMtime.OK || !fr.StatStart.OK {
		return 0, false
	}
	d := fr.ProcMtime.Unix - fr.StatStart.Unix
	if d < 0 {
		d = -d
	}
	return d, d > startEstimateSlackSeconds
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

// joinCaveats concatenates two mandatory qualifiers for one finding. Both must
// reach the journal, and Log appends the result after the value cap.
func joinCaveats(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

func evalConfigFact(f ConfigFact, in Inputs, gateOK bool, gateDetail, gateCaveat string) Finding {
	out := Finding{Check: f.Check, Source: SourceConfigFile, Want: f.Want, Result: ResultUnobserved}
	if !gateOK {
		out.Detail, out.Caveat = gateDetail, gateCaveat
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

func evalPluginNotDisabled(in Inputs, gateOK bool, gateDetail, gateCaveat string) Finding {
	out := Finding{
		Check: CheckVerifierPluginNotDisabled, Source: SourceConfigFile,
		Want: "not-listed", Result: ResultUnobserved,
	}
	if !gateOK {
		out.Detail, out.Caveat = gateDetail, gateCaveat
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
