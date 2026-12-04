// Package verifierreport is the boot-time self-report for the ADR-20 containerd
// bindir image verifier (ADR-20 V7). It logs what the provider OBSERVED about
// the control's configuration and installation, so an operator who has turned
// the control off without knowing it gets a signal.
//
// IT CONCLUDES NOTHING. The report is a list of observations, each one tagged
// with the instrument that produced it and a closed result vocabulary
// (ok | unexpected | unobserved). No line, count or summary is a verdict that the
// pull-time pin is applied to any pull, and no code in this package may
// combine the observations into one. A boot or reconcile preflight that
// recomputed upstream's CheckLocalImagePullConfigs predicate and concluded
// "therefore the verifier is consulted" was explicitly REJECTED for ADR-20: it
// manufactures assurance that rots at the next containerd bump. The moment any
// code here derives a verdict, it has become that rejected design.
//
// What the facts are, and what they are not:
//
//   - config-file facts come from `containerd config dump`, which MEASURABLY
//     re-reads /etc/containerd/config.toml and merges the CLI binary's own
//     defaults; it never contacts the daemon (it still produces a full document
//     with containerd stopped). It therefore describes the FILE AS RESOLVED NOW.
//     A config edited after the daemon started, and then restored, reads clean
//     while the daemon still runs the edit (measured: use_local_image_pull =
//     true loaded, file restored without a restart, dump reported false). So no
//     config-file fact may render ok unless the file is not newer than the
//     daemon's start time and the daemon was not started with another --config.
//   - the daemon fact comes from `ctr deprecations list`. Empty stdout means
//     "none reported" ONLY at exit status 0: with containerd down ctr exits
//     non-zero, and at zero deprecations it prints zero bytes.
//   - filesystem facts use Lstat, never Stat: containerd execs
//     filepath.Join(bin_dir, name) and exec follows symlinks while ReadDir lists
//     them, so a Stat-based check would call a symlinked foreign binary "one
//     regular root-owned file".
//
// The key facts are read by a table-scoped line scanner, not a whole-text
// match. The dump spells bin_dir twice (the CRI cni table and ours) and
// max_concurrent_downloads twice (the CRI images table and the transfer
// service, the CRI one being the trigger that matters), so a key is accepted
// ONLY from its expected table, and zero or more-than-one occurrence there is
// unobserved, never a pick. An absent key is unobserved, not ok-because-the-
// default-is-false: a silent default is the whole hazard.
//
// SECRETS. `containerd config dump` renders registry usernames, passwords and
// auth blobs in cleartext. The only dump-derived text that reaches a line is
// the value of a REQUESTED key read from its own expected table (that scalar is
// the report's purpose), after kubeadm.Sanitize, the 256-byte cap and %q.
// Everything else is dropped and reduced to a closed status: other tables,
// other keys, stderr, runner error text, and over-cap or unparseable output
// (parse failure logs the byte count and the key being looked for, nothing
// else). Instrument errors are reduced to a closed Failure enum before they
// leave Collect, and deprecation IDs are never echoed: the report prints its
// own three literals.
// Every value that does reach a line goes through kubeadm.Sanitize, is capped
// at 256 bytes and is %q-quoted. That is the deliberate contrast with ADR-20's
// decision NOT to sanitize the verifier's refusal message, where Sanitize would
// have eaten the digests that were the substance; this report carries none.
//
// RESOLVED DISAGREEMENT (severity). Security argued for Warn on every line;
// the maintainer chose Error for an unexpected observation so that
// `journalctl -p err` surfaces a disabled pin. The "verifier-report:" prefix and
// the untouched process exit code keep it unmistakable for an import failure.
// unobserved is Warn, ok is Info.
//
// MUST NEVER ESCALATE. ObserveAndLog returns nothing, retries nothing, sleeps
// on nothing, recovers any panic, and is bounded (5s per exec, 15s in total).
// It cannot fail a boot. Emission is logs only: no Status field and no Node
// annotation, because a per-node "the pin was not observed" value would publish
// a weakness map to any in-cluster principal with node read (OQ-20-1 / V8).
package verifierreport
