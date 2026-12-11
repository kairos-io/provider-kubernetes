package verifierreport

import "github.com/kairos-io/provider-kubernetes/internal/imageverifier"

// Check names one observed fact. The set is closed.
type Check string

// The twelve observed facts, in report order.
const (
	CheckBinDir                     Check = "bin_dir"
	CheckBinDirEntry                Check = "bin_dir_entry"
	CheckUseLocalImagePull          Check = "use_local_image_pull"
	CheckMaxConcurrentDownloads     Check = "max_concurrent_downloads"
	CheckDisableSnapshotAnnotations Check = "disable_snapshot_annotations"
	CheckDiscardUnpackedLayers      Check = "discard_unpacked_layers"
	CheckImagePullWithSyncFS        Check = "image_pull_with_sync_fs"
	CheckRegistryDeprecations       Check = "registry_deprecations"
	CheckLegacyBinDir               Check = "legacy_bin_dir"
	CheckMaxVerifiers               Check = "max_verifiers"
	CheckPerVerifierTimeout         Check = "per_verifier_timeout"
	CheckVerifierPluginNotDisabled  Check = "verifier_plugin_not_disabled"
)

// Result is the closed outcome vocabulary of one observation. There is
// deliberately no boolean and no word that reads as a verdict.
type Result string

const (
	// ResultOK means the instrument ran, produced an unambiguous reading, and
	// the reading equals what the installed configuration is expected to be.
	ResultOK Result = "ok"
	// ResultUnexpected means the instrument produced an unambiguous reading
	// that differs from the expected one.
	ResultUnexpected Result = "unexpected"
	// ResultUnobserved means the reading could not be taken or could not be
	// attributed to the running daemon. It is never rendered as ok.
	ResultUnobserved Result = "unobserved"
)

// Source names the instrument a reading came from.
type Source string

const (
	SourceConfigFile Source = "config-file"
	SourceDaemon     Source = "daemon"
	SourceFilesystem Source = "filesystem"
)

// Level is the log severity a line is emitted at.
type Level int

const (
	LevelInfo Level = iota
	LevelWarn
	LevelError
)

// Dump table names, in the DUMP's own spelling (single-quoted). The shipped
// config.toml writes them double-quoted; the scanner accepts either.
const (
	TableBinDir    = "plugins.'io.containerd.image-verifier.v1.bindir'"
	TableCRIImages = "plugins.'io.containerd.cri.v1.images'"
)

// VerifierPluginID is the containerd plugin id of the bindir image verifier. A
// copy of it in the root disabled_plugins array turns the control off while the
// explicit plugin table still renders in the dump.
const (
	VerifierPluginID   = "io.containerd.image-verifier.v1.bindir"
	DisabledPluginsKey = "disabled_plugins"
)

// Filesystem locations. LegacyBinDir is containerd's upstream default bin_dir:
// on Kairos /opt is persistent and writable.
const (
	ConfigPath = "/etc/containerd/config.toml"
	// ReferenceConfigPath is a second, unmodified copy of the very file the
	// image installs at ConfigPath, shipped so the report can compare CONTENT
	// instead of only timestamps, and so an operator who sees a difference can
	// diff the two paths to find out what it is.
	//
	// It lives under /system because that is image content on Kairos: ConfigPath
	// is on an ephemeral tmpfs overlay (MEASURED: /system/oem/00_rootfs.yaml
	// sets RW_PATHS="/var /etc /srv" with OVERLAY=tmpfs, and /etc/containerd is
	// NOT in PERSISTENT_STATE_PATHS), so both files are restored from the same
	// image on every boot and move together across an upgrade or a rollback.
	ReferenceConfigPath = "/system/provider-kubernetes/containerd/config.toml"
	LegacyBinDir        = "/opt/containerd/image-verifier/bin"
)

// ConfigProvenance is the closed vocabulary of the content observation. It is
// deliberately NOT a Result: a Result would have to be counted in the summary
// and would invite the inference that a content match licenses the config-file
// facts, which it does not (see Report.Config).
type ConfigProvenance string

const (
	// ProvenanceImageBaked means both paths were read as regular files with
	// identical bytes during this run. It describes those two reads and nothing
	// else: not which bytes the daemon parsed (ScopeNote clause 6), and not
	// whether the reference copy is the one the image shipped (clause 7) -- the
	// code observes path identity, never the reference copy's provenance.
	ProvenanceImageBaked ConfigProvenance = "image-baked"
	// ProvenanceDiffers means both are regular files whose contents are not
	// identical. It names no cause: a deliberate local customization and an
	// edit made during this boot both produce it.
	ProvenanceDiffers ConfigProvenance = "differs"
	// ProvenanceInstalledNotRegular means ConfigPath exists but is not a regular
	// file, so there are no contents to compare. This is a POSITIVE observation
	// and logs at error, not an instrument limit: if an unhashable file were
	// merely unavailable, the cheapest way to quiet this line would be to make
	// the file unhashable -- the one move available to an adversary who can
	// write /etc but not the image.
	ProvenanceInstalledNotRegular ConfigProvenance = "installed-not-regular"
	// ProvenanceInstalledUnreadable means ConfigPath could not be read as a
	// regular file for a reason other than being a non-regular file: it is
	// absent, its Lstat failed, or it was swapped between the Lstat and the open
	// (the post-open fstat then refuses it). It logs at ERROR for the same reason
	// installed-not-regular does, and more so: deleting the file is cheaper than
	// replacing it with a FIFO, and it also closes the freshness gate, so this
	// line is the only thing left describing the config. If it were the quieter
	// unavailable, deletion would be the cheapest way to silence the whole
	// config channel (security review R-20-A3-1).
	ProvenanceInstalledUnreadable ConfigProvenance = "installed-unreadable"
	// ProvenanceUnavailable means the REFERENCE side could not be read, so no
	// comparison was made. It never describes an installed-side failure, but it
	// does NOT mean the installed file read cleanly either: a missing or
	// non-regular reference short-circuits the read before the installed file
	// is opened. Its text therefore says nothing about the installed file
	// either way (R-20-A3-5). It is the zero value's meaning too, so a Report
	// that was never evaluated cannot render as a match.
	ProvenanceUnavailable ConfigProvenance = "unavailable"
)

// Level returns the severity the content line is emitted at. A difference is
// INFO by maintainer decision: it is a provenance observation, not a hazard
// signal, and it fires on a comment exactly as readily as on a weakened
// setting. The nine config-file facts are where a weakening shows up, each tied
// to a documented bypass; a chronic error here would teach operators to
// discount the verifier-report: prefix those nine facts share.
func (p ConfigProvenance) Level() Level {
	switch p {
	case ProvenanceImageBaked, ProvenanceDiffers:
		return LevelInfo
	case ProvenanceInstalledNotRegular, ProvenanceInstalledUnreadable:
		return LevelError
	}
	// ProvenanceUnavailable and the zero value.
	return LevelWarn
}

// ConfigFact is one config-file expectation: the key must appear in exactly
// the named table, with the wanted value. It is the single list consumed by
// both this package's report and the IR-12 e2e gate.
type ConfigFact struct {
	Check Check
	// Table is the dump spelling of the table the key must be read from.
	Table string
	Key   string
	// Want is the scalar value's text, with string quotes removed.
	Want string
}

// configFacts is the shared check/table/want list. Note bin_dir's want is the
// DIRECTORY, imageverifier.BinDir, not the installed file path.
var configFacts = []ConfigFact{
	{CheckBinDir, TableBinDir, "bin_dir", imageverifier.BinDir},
	// max_verifiers = 0 disables every verifier (upstream skips entry i when
	// i+1 > max_verifiers), so the plugin table's other two keys are facts too.
	{CheckMaxVerifiers, TableBinDir, "max_verifiers", "10"},
	{CheckPerVerifierTimeout, TableBinDir, "per_verifier_timeout", "10s"},
	{CheckUseLocalImagePull, TableCRIImages, "use_local_image_pull", "false"},
	// The CRI images table ONLY: the transfer-service table repeats this key
	// with the same default, and is not the trigger.
	{CheckMaxConcurrentDownloads, TableCRIImages, "max_concurrent_downloads", "3"},
	{CheckDisableSnapshotAnnotations, TableCRIImages, "disable_snapshot_annotations", "true"},
	{CheckDiscardUnpackedLayers, TableCRIImages, "discard_unpacked_layers", "false"},
	{CheckImagePullWithSyncFS, TableCRIImages, "image_pull_with_sync_fs", "false"},
}

// ConfigFacts returns a copy of the shared check/table/want list.
func ConfigFacts() []ConfigFact {
	out := make([]ConfigFact, len(configFacts))
	copy(out, configFacts)
	return out
}

// ConfigFactFor returns the shared entry for c.
func ConfigFactFor(c Check) (ConfigFact, bool) {
	for _, f := range configFacts {
		if f.Check == c {
			return f, true
		}
	}
	return ConfigFact{}, false
}
