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
// THE CONTENT OBSERVATION (ADR-20-A3) is one extra line, and it is NOT a fact.
// It compares ConfigPath against ReferenceConfigPath -- a second, unmodified
// copy of the very file the image installs -- and reports one of five closed
// values: image-baked, differs, installed-not-regular, installed-unreadable or
// unavailable. It is
// deliberately not a Check, is not counted in the summary, and may never gate,
// open, downgrade or upgrade any other observation. configGate's signature is
// narrowed to (ExecOutput, Freshness) so the compiler, not a comment, keeps it
// from seeing the content reading.
//
// Why a match licenses nothing. "The bytes match, therefore the dump describes
// the running daemon" is false, and the counterexample is the same one that
// makes the freshness gate necessary: restore the canonical file WITHOUT
// restarting containerd, and the bytes match, the nine config-file facts match
// the restored file, and the daemon still runs the config it parsed at start.
// The freshness gate catches that (the restore leaves a fresh mtime, which
// closes the gate); a content comparison cannot. A bind mount over ConfigPath
// is worse: the on-disk file stays pristine while containerd parsed something
// else, and that is stable rather than a race. Hence ScopeNote clause (6),
// emitted on every run next to the observation itself.
//
// Nor does a match say the reference copy is the image's. The code compares two
// paths; it observes nothing about where the reference copy came from -- no
// recorded digest, no read-only-mount check. Anyone who can write or bind-mount
// both paths gets image-baked for free, which is why the detail names "the
// reference copy at the path above" and never "the copy this image ships", and
// why ScopeNote carries clause (7).
//
// What it does add, which is coverage rather than strength: the twelve facts
// watch nine enumerated keys, so they say nothing about the rest of the file --
// sandbox_image, the generated pinned_images table, an added imports, or
// whatever a future containerd release introduces. The content line covers the
// whole file. It is also the only observation here that involves no clock at
// all, so it still renders on a node whose clock is wrong, where the nine
// config-file facts go unobserved.
//
// Why the file and not a digest. ConfigPath is rewritten twice during the build
// (the sandbox_image sed, then the pinned_images splice), so a digest is a
// function of release x Kubernetes version x bundle variant and cannot be a
// compile-time constant. A digest recorded before either mutation would make
// every node report differs forever, silently. Shipping the file removes that
// ordering hazard, and it gives the operator something to diff -- a single bit
// of "not identical" is otherwise unactionable.
//
// Why differs is INFO. ConfigPath is on an ephemeral tmpfs overlay on Kairos
// (MEASURED: /system/oem/00_rootfs.yaml sets RW_PATHS="/var /etc /srv" with
// OVERLAY=tmpfs, and /etc/containerd is NOT in PERSISTENT_STATE_PATHS), so both
// files are restored from the same image every boot and move together across an
// upgrade or a rollback. A difference is therefore a live, same-boot
// modification or a deliberate customization re-applied by cloud-config -- not
// accumulated drift. It still fires on a comment exactly as readily as on a
// weakened setting, so it carries no hazard information the nine value facts do
// not already carry, and a chronic error here would teach operators to discount
// the prefix those nine share. installed-not-regular and installed-unreadable
// are the exceptions and log at ERROR, because an unhashable or missing file
// must not be the cheapest way to quiet this line. Deleting the installed file
// is the cheapest move of all -- it also closes the freshness gate, leaving
// this line as the only thing describing the config -- so every installed-side
// failure is classified before any reference-side one, and unavailable (warn)
// means only that the REFERENCE could not be read. Its text says nothing about
// the installed file either way; it must never say the installed file is not
// implicated (ADR-20-A2, security review R-20-A3-1).
//
// The one new hazard it introduces, and why the read is written the way it is:
// hashRegularFile is the first place this package opens a path an attacker can
// influence. A FIFO there would block forever -- TotalBudget is a context
// deadline and does nothing for a blocking syscall -- stalling the import unit
// to TimeoutStartSec=360. Hence Lstat-first, regular-files-only, O_NOFOLLOW,
// O_NONBLOCK, an fstat of the descriptor, and a bounded read. The size
// pre-check is a guard too, not an optimization: it denies the evasion of
// appending megabytes to blow the read cap and get the quieter unavailable.
//
// O_NONBLOCK closes the blocking OPEN of a FIFO and nothing else. A regular
// file on a hung FUSE or network mount blocks the read itself -- and an Lstat
// or Stat of it -- and no flag helps (R-20-A3-4). So every filesystem
// observation this package makes, not only the content read, runs under
// boundFS: in a goroutine, selected against fsOpTimeout (2s) and the caller's
// context, which carries TotalBudget. A hung observation is reported as not
// observed and charged to the path that hung, and the goroutine is abandoned.
// Bounding only the content read would not have been enough: configMtime stats
// the same path immediately afterwards, so the hang would merely have moved
// there.
//
// Against a FUSE mount whose daemon never answers, the abandoned thread waits
// uninterruptibly and the PROCESS cannot exit (measured, see bound.go). So
// import-images does not run the report itself: ObserveAndLogIsolated runs it
// in a helper process (HelperSubcommand, helper.go) and abandons the helper
// if it does not signal completion and exit in time (ADR-20-A4). A parent is
// never held by a stuck child, so import-images always exits; the cost of the
// report to it is bounded at about 22s whatever the filesystem does. The
// helper may then outlive the unit, stuck, until the mount is released.
//
// FORBIDDEN: the report must never repair ConfigPath. A privileged write driven
// by a content comparison would stomp a deliberate local customization and hand
// root a way to make the provider itself revert an operator's change.
//
// MUST NEVER ESCALATE. ObserveAndLog returns nothing, retries nothing, sleeps
// on nothing, recovers any panic -- including one raised inside a boundFS
// goroutine, which is carried back and re-raised in the caller -- and is
// bounded: 5s per exec, 2s per filesystem observation, 15s in total, with
// every bound derived from the one TotalBudget context.
// It cannot fail a boot. Emission is logs only: no Status field and no Node
// annotation, because a per-node "the pin was not observed" value would publish
// a weakness map to any in-cluster principal with node read (OQ-20-1 / V8).
package verifierreport
