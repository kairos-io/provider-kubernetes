package verifierreport

import "github.com/kairos-io/provider-kubernetes/internal/imageverifier"

// Check names one observed fact. The set is closed.
type Check string

// The eleven observed facts, in report order.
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
	ConfigPath   = "/etc/containerd/config.toml"
	LegacyBinDir = "/opt/containerd/image-verifier/bin"
)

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
