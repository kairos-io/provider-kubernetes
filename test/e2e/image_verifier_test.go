//go:build e2e

package e2e

// image_verifier_test.go is IR-12, the node-level gate for ADR-20: the
// lock-driven containerd bindir image verifier, which turns R-IMGPROV from
// detectable into prevented AT THE PULL.
//
// What R-IMGPROV is, in one sentence: containerd authenticates bytes->digest
// unconditionally but never authenticates tag->digest -- it takes the digest a
// tag resolves to from the registry's answer -- so a CRI pull of a bundled
// reference re-points an attested name at whatever the registry serves, and the
// build-time cosign verification recorded in images.lock stops binding the
// moment anything pulls. The verifier is handed exactly that mapping, as root,
// before the content is used, and may refuse.
//
// Why a NEGATIVE CONTROL is the assertion that earns this file's keep: ADR-16-A4
// established that a detector never observed to fire is not evidence, and a
// verifier is worse than a detector in this respect -- a verifier that always
// exits 0 (wrong lock path, wrong mode, silently failing open) is
// indistinguishable from a working one in every positive test. So (f) breaks the
// pin on purpose and requires the refusal to carry OUR binary name and OUR
// reason, which is what separates "we refused it" from "the network failed".
//
// IR-12 is connected-mode: a refusal can only be observed where a pull would
// otherwise SUCCEED. IR-11 (air-gap) is the complement and needs no change --
// there the verifier is never exec'd at all, because nothing pulls.

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kairos-io/provider-kubernetes/internal/hostexec"
	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
	"github.com/kairos-io/provider-kubernetes/internal/verifierreport"
)

const (
	// binContainerd is the daemon binary, used here only to read the EFFECTIVE
	// configuration (`containerd config dump`) rather than the shipped file:
	// the file is asserted by image_exec_path_test.go and verify-image-files.sh,
	// while this asserts what the running daemon actually resolved.
	binContainerd = hostexec.ContainerdPath
	// legacyVerifierBinDir is containerd's UPSTREAM DEFAULT bin_dir. On Kairos
	// /opt is persistent and writable, so if an operator ever replaces
	// /etc/containerd/config.toml wholesale the daemon would execute whatever
	// lives here, as root, on every pull. It must not be a usable landing site.
	legacyVerifierBinDir = verifierreport.LegacyBinDir
	// unpinnedRef is a small image no images.lock lists, used to prove the
	// mandatory default-allow. The verifier runs on EVERY CRI pull, so if an
	// unlisted reference were refused, every workload image on the node would
	// break.
	unpinnedRef = "registry.k8s.io/pause:3.9"
	// verifierProbeTimeout bounds one direct invocation of the verifier.
	verifierProbeTimeout = 30 * time.Second
)

// TestImageVerifierPinsBundledRefs is IR-12.
func TestImageVerifierPinsBundledRefs(t *testing.T) {
	requireRegistryEgress(t)

	nc := startNode(t, uniqueName("imgverify"))
	lock := readBundleLock(t, nc, "IR-12")

	// (a) The verifier must be installed, be the ONLY thing in bin_dir, and be
	// executable. Each clause is load-bearing rather than tidy:
	//   - exactly one entry: containerd runs at most max_verifiers (10) entries
	//     in lexical order and SILENTLY SKIPS the excess, so files sorting ahead
	//     of ours could crowd it out of the invocation set with no error at all;
	//   - a regular file: containerd lists directories too and would try to
	//     exec one;
	//   - mode 0755 and actually executable: a 0644 or wrong-architecture entry
	//     makes containerd fail CLOSED on its own exec error, blocking EVERY
	//     pull on the node, user workloads included.
	entries := strings.Fields(strings.TrimSpace(execBoundedOut(t, nc,
		binFind, imageverifier.BinDir, "-mindepth", "1", "-maxdepth", "1")))
	if len(entries) != 1 || entries[0] != imageverifier.InstalledPath {
		t.Fatalf("IR-12 (a): %s must hold exactly one entry, %s; found %v",
			imageverifier.BinDir, imageverifier.InstalledPath, entries)
	}
	if got := strings.TrimSpace(execBoundedOut(t, nc, binStat, "-c", "%F|%u:%g|%a",
		imageverifier.InstalledPath)); got != "regular file|0:0|755" {
		t.Fatalf("IR-12 (a): %s is %q, want regular file|0:0|755 -- a non-executable or "+
			"non-regular entry here makes containerd refuse every pull on the node",
			imageverifier.InstalledPath, got)
	}
	t.Logf("IR-12 (a): %s is installed, sole, root-owned and executable", imageverifier.InstalledPath)

	// (b) The EFFECTIVE bin_dir must be ours. This is the one property no
	// build-time assert can cover: replacing /etc/containerd/config.toml -- a
	// routine air-gap instruction -- reverts bin_dir to the upstream default
	// under the persistent, writable /opt, which does not merely disable the pin
	// but turns a root-exec-on-every-pull hook into an attacker-reachable path.
	dump := execBoundedOut(t, nc, binContainerd, "config", "dump")
	// Table-scoped: the dump spells bin_dir twice (the CRI cni table has its own,
	// empty one), so a whole-text match could read the inert occurrence.
	binDirFact, _ := verifierreport.ConfigFactFor(verifierreport.CheckBinDir)
	if got, st := verifierreport.LookupKey(dump, binDirFact.Table, binDirFact.Key); st != verifierreport.LookupFound || got != binDirFact.Want {
		t.Fatalf("IR-12 (b): the running daemon's image-verifier bin_dir is not %s (lookup status %d, value %q); "+
			"the pin is not in force on this node\n--- config dump (image-verifier) ---\n%s",
			imageverifier.BinDir, st, got, grepLines(dump, "bin_dir"))
	}
	if out, err := nc.ExecTimeout(verifierProbeTimeout, binTest, "-e", legacyVerifierBinDir); err == nil {
		t.Fatalf("IR-12 (b): %s EXISTS (%q). It is containerd's default bin_dir and lives on the "+
			"Kairos-persistent, writable /opt, so it must not be a usable landing site for a "+
			"root-exec-on-every-pull hook", legacyVerifierBinDir, strings.TrimSpace(out))
	}
	t.Logf("IR-12 (b): the effective bin_dir is %s, and the persistent %s does not exist",
		imageverifier.BinDir, legacyVerifierBinDir)

	// (c) The configuration inputs that decide whether the verifier is consulted
	// AT ALL. Upstream's CheckLocalImagePullConfigs silently routes CRI pulls
	// through the legacy puller -- which never calls a verifier -- when any of
	// these differ, and `max_concurrent_downloads` is compared against a
	// hardcoded literal 3, so tuning a performance knob for a slow air-gap link
	// would disable image verification. Asserting the EFFECTIVE values catches a
	// containerd bump that moves a default; it cannot catch the fallback itself,
	// which is why (f) exists.
	//
	// The list is the SAME table the boot self-report renders from
	// (verifierreport.ConfigFacts), read table-scoped: max_concurrent_downloads
	// appears in both the CRI images table (the trigger) and the transfer
	// service table (inert), and a whole-text match is satisfied by either.
	for _, f := range verifierreport.ConfigFacts() {
		if f.Check == verifierreport.CheckBinDir {
			continue // asserted in (b)
		}
		got, st := verifierreport.LookupKey(dump, f.Table, f.Key)
		if st != verifierreport.LookupFound || got != f.Want {
			t.Errorf("IR-12 (c): the running daemon reports %s = %q (lookup status %d) in %s, want %q; "+
				"a CRI pull may be routed around the verifier entirely\n%s",
				f.Key, got, st, f.Table, f.Want, grepLines(dump, f.Key))
		}
	}
	// Beyond the self-report's table: max_verifiers must never be 0 (that
	// disables EVERY verifier rather than capping them, so a "cap it down" edit
	// would turn the control off silently), and pinning per_verifier_timeout
	// makes a future upstream default change show up here instead of on a node.
	for _, p := range []struct{ key, want string }{
		{"max_verifiers", "10"},
		{"per_verifier_timeout", "10s"},
	} {
		got, st := verifierreport.LookupKey(dump, binDirFact.Table, p.key)
		if st != verifierreport.LookupFound || got != p.want {
			t.Errorf("IR-12 (c): the running daemon reports %s = %q (lookup status %d), want %q\n%s",
				p.key, got, st, p.want, grepLines(dump, p.key))
		}
	}
	for _, forbidden := range []string{"registry.mirrors", "registry.configs", "registry.auths"} {
		if strings.Contains(dump, forbidden) {
			t.Errorf("IR-12 (c): the running daemon has a %s table; this SILENTLY bypasses the "+
				"image verifier, and `config dump` still reports use_local_image_pull = false. "+
				"Use registry config_path with certs.d/<host>/hosts.toml instead", forbidden)
		}
	}
	t.Logf("IR-12 (c): the effective image-pull configuration keeps pulls on the verifier's path")

	// (d) The boot import must still succeed with the verifier live. This is the
	// property that could have sunk the whole design: `ctr images import` is not
	// a pull, so the verifier is not consulted -- but that was measured, and a
	// measurement is not a guarantee once the binary actually ships.
	props := waitImportUnitSettled(t, nc)
	if v := importUnitViolations(props); len(v) > 0 {
		t.Fatalf("IR-12 (d): %s did not complete successfully with the verifier installed: %s "+
			"(properties %v)", imageImportUnit, strings.Join(v, "; "), props)
	}
	t.Logf("IR-12 (d): the boot import still reports success for all %d lock entries", len(lock.Images))

	// (e) POSITIVE: a bundled reference pulls through the installed verifier.
	pinned := pauseLockEntry(t, lock)
	if out, err := pullRef(t, nc, pinned.Ref); err != nil {
		t.Fatalf("IR-12 (e): pulling the bundled %s was REFUSED with the lock intact: %v\n%s\n"+
			"the verifier is rejecting attested content, which would block the control plane",
			pinned.Ref, err, trimForLog(out))
	}
	t.Logf("IR-12 (e): the bundled %s pulls cleanly through the verifier", pinned.Ref)

	// (f) NEGATIVE CONTROL: break the pin and require the refusal to be ours.
	// The substitution is length-preserving so images.lock stays canonical and
	// the strict parser still accepts it -- otherwise this would test the parser
	// rather than the policy. Mutating the lock is only possible because the e2e
	// node is a container; on a real node /system is read-only, which is exactly
	// the property that makes the lock a usable trust root.
	assertDriftIsRefused(t, nc, lock, pinned)

	// (g) PASSTHROUGH: an unlisted reference must still pull. The verifier runs
	// on every CRI pull, so a regression here breaks every workload image.
	if out, err := pullRef(t, nc, unpinnedRef); err != nil {
		t.Fatalf("IR-12 (g): the unlisted %s was refused: %v\n%s\n"+
			"default-allow for references images.lock does not list is mandatory",
			unpinnedRef, err, trimForLog(out))
	}
	t.Logf("IR-12 (g): the unlisted %s still pulls; default-allow holds", unpinnedRef)

	// (i) The POSITIVE GATE for the boot self-report (ADR-20 V7). `import-images`
	// logs what it OBSERVED about this control before importing anything, and
	// `--verify-only` is the operator's on-demand, side-effect-free form of the
	// same report. This is the only place the report's own instruments -- three
	// root execs, two directory reads and the /proc freshness reads -- run
	// against a real containerd instead of a fixture, and the only place where
	// "nothing the report emits lands after image-import's summary line" can be
	// checked end to end.
	//
	// It runs HERE, before anything in this test touches
	// /etc/containerd/config.toml, and that placement is load-bearing: every
	// config-file fact renders unobserved unless config.toml is strictly older
	// than containerd's start, so a report read after (j)'s or (h)'s restart
	// would legitimately come back with nine of the twelve facts unobserved.
	assertSelfReportObservesAHealthyNode(t, nc, lock)

	// (j) The NEGATIVE CONTROL for the self-report, and the assertion that earns
	// it: ADR-16-A4 ruled that a detector never observed to fire is not
	// evidence. registry_deprecations is the one fact of the twelve whose source
	// is the RUNNING DAEMON rather than a file or a directory, so it is the one
	// whose permanent "ok" nothing else would catch.
	assertSelfReportSeesTheRegistryBypass(t, nc, lock)

	// (h) The guard, exercised. The commonest way to lose this control is the
	// deprecated registry.mirrors table, which reroutes CRI pulls to the legacy
	// puller that consults no verifier -- and `config dump` keeps reporting
	// use_local_image_pull = false, so (c) cannot catch it. The shipped config
	// sets registry.config_path precisely because it is INCOMPATIBLE with
	// mirrors, converting that silent bypass into a refusal to load the CRI
	// image plugin. This asserts the incompatibility is real on the shipped
	// config, because it is the only thing standing between an operator's
	// mirror and an unverified pull path. Runs last: it deliberately breaks CRI.
	assertMirrorsCannotSilentlyBypass(t, nc)
}

// assertMirrorsCannotSilentlyBypass is IR-12 (h). It adds the deprecated
// registry.mirrors table to the node's containerd config and requires CRI to
// become UNAVAILABLE rather than quietly switching to the unverified puller.
//
// The expected outcome is specific and worth stating, because it looks like a
// kubelet fault: containerd declines to load io.containerd.cri.v1.images and
// everything depending on it, the CRI API answers Unimplemented, and the daemon
// itself stays up with exit status 0.
// restoreContainerdConfigOnce returns a restore function that rewrites
// containerd's configuration and restarts the daemon AT MOST ONCE, however many
// times it is called.
//
// Both (h) and (j) restore inline, so that the assertions following the restore
// run against a known-good daemon, AND register the same function with
// t.Cleanup, so a t.Fatalf between the two does not leave the node broken for
// the scenarios after it. That is deliberate, but it means the restart is
// attempted twice per scenario and the second attempt has nothing to do.
//
// It is not merely wasteful. systemd rate-limits unit starts
// (DefaultStartLimitBurst over DefaultStartLimitIntervalSec), and IR-12 now
// restarts containerd twice in (j) and twice in (h). The two redundant cleanup
// restarts land back to back at the end of the test, and that is what tips the
// budget: this was MEASURED failing with "Job for containerd.service failed
// because start of the service was attempted too often" in (j)'s cleanup, after
// every (a)-(j) assertion had already passed. (h) alone stayed under the limit,
// which is why the pattern survived until (j) was added.
//
// So: run once, and clear any latched failure state first, because a unit that
// has already hit its start limit refuses the next start until it is reset --
// which would turn an unrelated earlier flake into a cascade of failures in
// every scenario after it.
func restoreContainerdConfigOnce(t *testing.T, nc *nodeContainer, original, label string) func() {
	t.Helper()
	var once sync.Once
	return func() {
		once.Do(func() {
			nc.WriteFile(t, containerdConfigPath, original, "0644")
			// Best-effort: succeeds trivially when the unit has not failed, and
			// is the documented prerequisite for a start once it has.
			_, _ = nc.execErr(hostexec.SystemctlPath, "reset-failed", "containerd")
			if out, err := nc.execErr(hostexec.SystemctlPath, "restart", "containerd"); err != nil {
				t.Fatalf("%s: could not restart containerd after restoring %s: %v\n%s",
					label, containerdConfigPath, err, trimForLog(out))
			}
		})
	}
}

func assertMirrorsCannotSilentlyBypass(t *testing.T, nc *nodeContainer) {
	t.Helper()

	original, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCat, containerdConfigPath)
	if err != nil {
		t.Fatalf("IR-12 (h): could not read %s: %v", containerdConfigPath, err)
	}
	restore := restoreContainerdConfigOnce(t, nc, original, "IR-12 (h)")
	t.Cleanup(restore)

	nc.WriteFile(t, containerdConfigPath, original+
		"\n[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"registry.k8s.io\"]\n"+
		"  endpoint = [\"https://registry.k8s.io\"]\n", "0644")
	if out, err := nc.execErr(hostexec.SystemctlPath, "restart", "containerd"); err != nil {
		t.Fatalf("IR-12 (h): containerd would not restart with a mirrors table: %v\n%s",
			err, trimForLog(out))
	}

	// CRI must be gone, not quietly unverified.
	nc.waitFor(t, "the CRI image service refuses to serve with a mirrors table", airgapProbeTimeout, func() bool {
		stdout, stderr, err := nc.ExecStdoutTimeout(dockerTimeout, binCrictl,
			"--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint, "images")
		return err != nil || strings.Contains(stdout+stderr, "Unimplemented")
	})
	journal, _, _ := nc.ExecStdoutTimeout(dockerTimeout, binJournalctl,
		"-u", "containerd", "--no-pager", "-n", "200")
	if !strings.Contains(journal, "invalid cri image config") {
		t.Fatalf("IR-12 (h): CRI is unavailable but containerd never reported "+
			"'invalid cri image config'. The mirrors/config_path incompatibility is what converts "+
			"the commonest bypass into a visible failure; if it stopped holding, a mirrors table "+
			"would silently route pulls around the verifier.\n--- journal ---\n%s",
			trimForLog(journal))
	}
	t.Logf("IR-12 (h): a mirrors table takes the CRI image plugin down instead of silently " +
		"bypassing the verifier, and containerd stays up to be diagnosed")

	restore()
	nc.waitFor(t, "CRI serves again after restoring the config", airgapConvergeTimeout, func() bool {
		_, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCrictl,
			"--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint, "images")
		return err == nil
	})
	t.Logf("IR-12 (h): config restored and CRI serves again")
}

// selfReportChecks is the twelve facts the ADR-20 V7 self-report emits, in
// report order. It is written out here rather than derived from the package so
// that adding a fact without deciding what IR-12 should assert about it fails
// the summary's facts= comparison below instead of going silently ungated.
//
// Three of these were added after the first implementation shipped, and the
// reason is worth keeping: the report read bin_dir from the verifier plugin's
// own table but not the other two keys in it, and MEASURED on a live node,
// max_verifiers = 0 (one token, upstream's (i+1) > max_verifiers skips the
// first entry too) left a drifted pull of a pinned reference SUCCEEDING while
// the report said facts=9 ok=9 unexpected=0 unobserved=0. Adding the bindir
// plugin to the root disabled_plugins array does the same, and `containerd
// config dump` still renders the table because it is written in the file. A
// self-report blind to the off-switches in the control's own configuration is
// worse than none, because it reads as reassurance.
var selfReportChecks = []verifierreport.Check{
	verifierreport.CheckBinDir,
	verifierreport.CheckMaxVerifiers,
	verifierreport.CheckPerVerifierTimeout,
	verifierreport.CheckBinDirEntry,
	verifierreport.CheckUseLocalImagePull,
	verifierreport.CheckMaxConcurrentDownloads,
	verifierreport.CheckDisableSnapshotAnnotations,
	verifierreport.CheckDiscardUnpackedLayers,
	verifierreport.CheckImagePullWithSyncFS,
	verifierreport.CheckVerifierPluginNotDisabled,
	verifierreport.CheckRegistryDeprecations,
	verifierreport.CheckLegacyBinDir,
}

// selfReportMandatoryWording is wording every run of the report must carry:
// clauses of the closing not-observed line, and the summary's refusal to
// render a verdict. It is spelled out here and NOT referenced from the package's
// own constants on purpose -- comparing the report against the string it is
// generated from would pass however the text was edited, and the point of these
// clauses is that they are the limits of the claim (ADR-16-A4: a report that
// stops saying what it cannot see starts manufacturing assurance).
var selfReportMandatoryWording = []string{
	"whether any individual pull was routed through the verifier",
	"any fallback condition a future containerd release may add",
	"ctr images pull --local",
	"images already in the local store, which are never re-pulled",
	// ADR-20-A3 clause (6). This is the limit that keeps the content line from
	// reading as assurance: a byte-identical file says nothing about which bytes
	// the daemon actually parsed. If it ever stops being emitted, config=image-baked
	// becomes a line an operator can mistake for "the pin is in force".
	"whether the daemon parsed the bytes now on disk, which no file comparison can show",
	// Clause (7), from the security review of the implementation (R-20-A3-2):
	// the comparison is between two PATHS, and nothing observes that the
	// reference copy is the image's. Without this clause image-baked overclaims.
	"whether the reference copy itself is the one this image shipped",
	"not a verdict on whether the pull-time pin is applied to any pull",
}

// factNeedle is the needle for one self-report line: three fixed keys in their
// fixed order, and nothing else. Matching this rather than a whole line is
// deliberate -- an edit to a detail text must not fail these gates -- and the
// trailing " source=" is not decoration: "check=bin_dir" is a PREFIX of
// "check=bin_dir_entry", so a needle that stopped at the check name would
// happily match the wrong fact.
func factNeedle(check verifierreport.Check, result verifierreport.Result) string {
	return "verifier-report: check=" + string(check) + " result=" + string(result) + " source="
}

// reportLineFor returns the one self-report line for check, from the match
// onward, or "" if the report emitted none. logrus's non-TTY text format wraps
// the message in msg="..." and escapes the inner quotes, so the line is found by
// substring and never compared whole.
func reportLineFor(out string, check verifierreport.Check) string {
	needle := "verifier-report: check=" + string(check) + " result="
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, needle); i >= 0 {
			return strings.TrimSpace(line[i:])
		}
	}
	return ""
}

// reportLineContaining returns the first report line holding needle, trimmed the
// same way reportLineFor trims: the journal wraps these lines in msg="...", so
// they are found by substring and never compared whole.
func reportLineContaining(out, needle string) string {
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, needle); i >= 0 {
			return strings.TrimSpace(line[i:])
		}
	}
	return ""
}

// assertSelfReportObservesAHealthyNode is IR-12 (i). On a node (a)-(g) have just
// proved healthy, all twelve observed facts must read ok, the summary must count
// them with no unexpected and no unobserved, and the two mandatory qualifiers
// must be present.
//
// Why the qualifiers are asserted at all, rather than left to the unit tests:
// they are the only thing standing between "here are twelve observations" and "the
// pin is in force", which this report must never say. A refactor that tidied the
// closing not-observed line or the use_local_image_pull caveat away would leave
// every other assertion in this file passing.
func assertSelfReportObservesAHealthyNode(t *testing.T, nc *nodeContainer, lock imagesLock) {
	t.Helper()

	// runImportImages bounds the exec (the importer must never hang), and its
	// parse already requires `image-import: summary` to be the last non-blank
	// line -- which is the first half of the ordering property re-asserted
	// explicitly below.
	run := runImportImages(t, nc, "IR-12 (i) import-images --verify-only",
		importImagesTimeout, execOptions{}, "--verify-only")
	out := run.Out
	if run.Code != 0 {
		t.Fatalf("IR-12 (i): import-images --verify-only exited %d, want 0. The self-report runs on "+
			"this path and must NEVER influence the exit code\n%s", run.Code, trimForLog(out))
	}
	if v := importRunViolations(run.importOutput, lock, wantImport{Outcome: "verified", VerifyOnly: true}); len(v) > 0 {
		t.Fatalf("IR-12 (i): import-images --verify-only no longer reports a verified bundle with the "+
			"self-report in the path: %s\n%s", strings.Join(v, "; "), trimForLog(out))
	}

	// Exactly one report per invocation, from exactly one place.
	if n := strings.Count(out, "verifier-report: summary "); n != 1 {
		t.Fatalf("IR-12 (i): %d verifier-report summary lines, want exactly 1; the report is emitted "+
			"once per invocation and from one call site\n%s", n, trimForLog(out))
	}

	// All twelve facts, each reported, each ok. A fact the report did not emit at
	// all and a fact it emitted with another result are different failures: the
	// first means a fact was dropped, the second means the node (or the
	// instrument) differs from what the image ships.
	var missing, notOK []string
	for _, c := range selfReportChecks {
		switch line := reportLineFor(out, c); {
		case line == "":
			missing = append(missing, string(c))
		case !strings.Contains(line, factNeedle(c, verifierreport.ResultOK)):
			notOK = append(notOK, line)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("IR-12 (i): the self-report emitted no line for %v. Every fact is reported on every "+
			"run, including the ones it could not observe -- silence is the one result it may not have\n%s",
			missing, trimForLog(out))
	}
	if len(notOK) > 0 {
		t.Fatalf("IR-12 (i): on a node (a)-(g) just proved healthy, the self-report did not read ok:\n%s\n\n%s\n\n%s",
			strings.Join(notOK, "\n"), selfReportFreshnessDiagnosis(t, nc), trimForLog(out))
	}

	wantSummary := fmt.Sprintf("verifier-report: summary facts=%d ok=%d unexpected=0 unobserved=0 dump=ok deprecations=ok",
		len(selfReportChecks), len(selfReportChecks))
	if !strings.Contains(out, wantSummary) {
		t.Fatalf("IR-12 (i): the self-report summary is not %q. If facts= moved, a fact was added or "+
			"removed without updating selfReportChecks; if dump= or deprecations= says failed, an "+
			"instrument did not run\n\n%s\n\n%s", wantSummary, selfReportFreshnessDiagnosis(t, nc), trimForLog(out))
	}

	// ADR-20-A3: on a node nothing has touched, the installed containerd config
	// must be byte-identical to the reference copy the image ships. This runs
	// before anything in this suite edits the config, so image-baked is the only
	// correct reading here.
	if !strings.Contains(out, "verifier-report: config=image-baked") {
		t.Fatalf("IR-12 (i): the content observation does not read image-baked on an untouched node. "+
			"Either the build shipped the reference copy and the installed config unequal -- check the "+
			"ordering guard after kairos-init in the Dockerfile -- or the reference copy is missing\n%s",
			trimForLog(out))
	}
	// And it must not be shaped like a fact, or a grep for the twelve picks it up.
	for _, forbidden := range []string{"config=image-baked result=", "check=config"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("IR-12 (i): the content line is shaped like a fact (%q); it is not one and is not "+
				"counted in the summary", forbidden)
		}
	}

	// The closing not-observed line, with its clauses. It is the one place where
	// what this report CANNOT see sits next to what it did see, so it is
	// mandatory on every run and must not be shortened to a docs link.
	if !strings.Contains(out, "verifier-report: not-observed=") {
		t.Fatalf("IR-12 (i): the closing not-observed line is missing. Without it the twelve ok lines "+
			"read as a clean bill of health for the pull path, which is exactly what they are not\n%s",
			trimForLog(out))
	}
	for _, w := range selfReportMandatoryWording {
		if !strings.Contains(out, w) {
			t.Fatalf("IR-12 (i): the self-report no longer says %q. That clause bounds the claim the "+
				"report makes; dropping it is a change to the claim, not to the wording\n%s", w, trimForLog(out))
		}
	}

	// The use_local_image_pull caveat, on the ok rendering specifically. That
	// key reads false both when CRI pulls go through the transfer service and
	// when a fallback has routed them to the legacy puller that consults no
	// verifier -- so an ok here WITHOUT the caveat reads as proof the verifier
	// was consulted. (j) is the live demonstration that it is not.
	useLocal := reportLineFor(out, verifierreport.CheckUseLocalImagePull)
	for _, w := range []string{"consults no verifier", "does not show that the verifier was consulted"} {
		if !strings.Contains(useLocal, w) {
			t.Fatalf("IR-12 (i): the use_local_image_pull line does not carry %q, so an operator reading "+
				"result=ok there would read it as proof the verifier is in the pull path:\n%s", w, useLocal)
		}
	}

	// Nothing the report emits may land after `image-import: summary outcome=`:
	// ADR-16-A2 decision 8 makes that the LAST line this command logs, and CI,
	// the release gate and this harness all read it as such. The comparison is
	// sound because every line involved is a logrus write on the same stream, so
	// their order in the captured output is their emission order.
	summaryAt := strings.LastIndex(out, "image-import: summary ")
	lastReportAt := strings.LastIndex(out, "verifier-report: ")
	if summaryAt < 0 || lastReportAt > summaryAt {
		t.Fatalf("IR-12 (i): a verifier-report line was emitted AFTER image-import's summary line "+
			"(summary at %d, last report line at %d). The summary must stay last: the release gate and "+
			"the boot-unit journal read it as the final line of this command\n%s",
			summaryAt, lastReportAt, trimForLog(out))
	}

	t.Logf("IR-12 (i): the self-report observed all %d facts as ok, counted them in one summary, "+
		"kept its qualifiers, and emitted nothing after image-import's summary", len(selfReportChecks))
}

// assertSelfReportSeesTheRegistryBypass is IR-12 (j), the self-report's NEGATIVE
// CONTROL: it makes registry_deprecations fire and requires the report to flip.
//
// Why it runs BEFORE (h) and does NOT share (h)'s setup, which looks like
// duplication and is not. (h) appends a mirrors table while leaving
// `registry.config_path` in place, and `mirrors` + `config_path` is REFUSED by
// containerd's own validation: the CRI image plugin declines to load, so the
// code that registers the cri-registry-mirrors deprecation never runs and
// `ctr deprecations list` stays empty. (h)'s state is therefore the one state in
// which this fact CANNOT fire -- asserting it there would have produced a
// detector that passes by never being exercised.
//
// Taking the config_path line out first puts the node in the genuinely dangerous
// state instead: the CRI image plugin loads, pulls are silently routed to the
// legacy puller that consults no verifier, and `containerd config dump` still
// reports use_local_image_pull = false (asserted below, because that measured
// blindness is the whole reason the report carries a daemon-sourced fact).
// (h) must also stay last because it leaves CRI unavailable until its own
// restore, so it is not a state any later assertion can start from.
func assertSelfReportSeesTheRegistryBypass(t *testing.T, nc *nodeContainer, lock imagesLock) {
	t.Helper()

	original, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCat, containerdConfigPath)
	if err != nil {
		t.Fatalf("IR-12 (j): could not read %s: %v", containerdConfigPath, err)
	}
	stripped, removed := withoutRegistryConfigPath(original)
	if removed != 1 {
		t.Fatalf("IR-12 (j): removed %d registry config_path assignments from %s, want exactly 1. "+
			"GUARD AGAINST THE INSTRUMENT: with config_path still set, containerd refuses the mirrors "+
			"table and the CRI image plugin never loads, so the deprecation this asserts is never "+
			"registered -- the control would look untested rather than broken", removed, containerdConfigPath)
	}

	restore := restoreContainerdConfigOnce(t, nc, original, "IR-12 (j)")
	t.Cleanup(restore)

	nc.WriteFile(t, containerdConfigPath, stripped+
		"\n[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"docker.io\"]\n"+
		"  endpoint = [\"https://mirror.invalid\"]\n", "0644")
	if out, err := nc.execErr(hostexec.SystemctlPath, "restart", "containerd"); err != nil {
		t.Fatalf("IR-12 (j): containerd would not restart with a mirrors table and no config_path: %v\n%s",
			err, trimForLog(out))
	}

	// GUARD AGAINST THE INSTRUMENT, part two: the CRI image service must be
	// SERVING. If it is not, this is (h)'s state -- the plugin failed to load --
	// and the deprecation assertion below would be measuring the wrong thing.
	nc.waitFor(t, "the CRI image service to serve with a mirrors table and no config_path",
		airgapConvergeTimeout, func() bool {
			_, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCrictl,
				"--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint, "images")
			return err == nil
		})

	// The config channel is BLIND to this. The key the build pins and (c)
	// asserts still reads false while CRI pulls no longer reach a verifier --
	// which is why one of the twelve facts has to come from the daemon, and why
	// the use_local_image_pull line carries a caveat on every rendering.
	dump := execBoundedOut(t, nc, binContainerd, "config", "dump")
	useLocal, _ := verifierreport.ConfigFactFor(verifierreport.CheckUseLocalImagePull)
	if got, st := verifierreport.LookupKey(dump, useLocal.Table, useLocal.Key); st != verifierreport.LookupFound || got != "false" {
		t.Fatalf("IR-12 (j): with a mirrors table live, %s reads %q (lookup status %d) in %s, want "+
			"\"false\". The measured premise of this fact is that the config channel cannot see this "+
			"bypass; if it now can, fact 3 has become sufficient and the daemon fact's wording needs "+
			"revisiting\n%s", useLocal.Key, got, st, useLocal.Table, grepLines(dump, useLocal.Key))
	}

	run := runImportImages(t, nc, "IR-12 (j) import-images --verify-only",
		importImagesTimeout, execOptions{}, "--verify-only")
	out := run.Out
	if run.Code != 0 {
		t.Fatalf("IR-12 (j): import-images --verify-only exited %d, want 0. The report must never change "+
			"the exit code, least of all when it has something to report\n%s", run.Code, trimForLog(out))
	}
	line := reportLineFor(out, verifierreport.CheckRegistryDeprecations)
	if !strings.Contains(line, factNeedle(verifierreport.CheckRegistryDeprecations, verifierreport.ResultUnexpected)) {
		t.Fatalf("IR-12 (j): with a live registry.mirrors table and the CRI image plugin serving, the "+
			"self-report did not flip registry_deprecations to unexpected:\n%s\n\nA detector never "+
			"observed to fire is not evidence (ADR-16-A4): if this cannot fire, every ok that fact "+
			"reports on a healthy node is worth nothing\n%s", line, trimForLog(out))
	}
	if !strings.Contains(line, "cri-registry-mirrors") {
		t.Fatalf("IR-12 (j): registry_deprecations flipped but does not name cri-registry-mirrors, so "+
			"the report is not saying WHICH fallback is live:\n%s", line)
	}

	// The report must stay a list of observations. The config-file facts cannot
	// see this bypass and must not be made to look as though they had: they may
	// read ok or unobserved here -- the restart above put the config's mtime
	// next to containerd's start, which is the freshness case (i) explains --
	// but never unexpected.
	for _, f := range verifierreport.ConfigFacts() {
		if l := reportLineFor(out, f.Check); strings.Contains(l, factNeedle(f.Check, verifierreport.ResultUnexpected)) {
			t.Errorf("IR-12 (j): the mirrors table turned the config-file fact %s unexpected:\n%s\n"+
				"a config-file fact may report only what the file says", f.Check, l)
		}
	}
	// Exactly one unexpected observation, and the summary counts it.
	if !strings.Contains(out, "unexpected=1 unobserved=") {
		t.Fatalf("IR-12 (j): the summary does not count exactly one unexpected observation\n%s", trimForLog(out))
	}
	// ADR-20-A3 positive control. (j)'s edit to the containerd config is live
	// right now, so the content observation MUST say differs. This is the one
	// thing the freshness gate has never had: a detector observed to fire. Under
	// ADR-16-A4 a detector never seen to fire is not evidence, so without this
	// the image-baked reading in (i) would be an unexercised default.
	if !strings.Contains(out, "verifier-report: config=differs") {
		t.Fatalf("IR-12 (j): the containerd config has been edited and is live, but the content "+
			"observation does not read differs. An unexercised image-baked is not evidence of "+
			"anything\n%s", trimForLog(out))
	}
	// The difference must not be allowed to read as tampering, and must not
	// change the tally: it is one info line beside the facts, not a fact.
	for _, banned := range []string{"was edited", "was tampered", "tampering detected"} {
		if line := reportLineContaining(out, "verifier-report: config="); strings.Contains(line, banned) {
			t.Errorf("IR-12 (j): the content line accuses someone (%q): %s", banned, line)
		}
	}
	t.Logf("IR-12 (j): a live registry.mirrors table flips registry_deprecations to unexpected and "+
		"names it, while %s still reads false in the dump", useLocal.Key)

	// Restore and prove the fact goes BACK to ok, so (h) starts from a known
	// config and so this cannot be a fact that is merely stuck on -- which would
	// be as useless as one stuck off.
	restore()
	nc.waitFor(t, "CRI serves again after restoring the containerd config", airgapConvergeTimeout, func() bool {
		_, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCrictl,
			"--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint, "images")
		return err == nil
	})
	back := runImportImages(t, nc, "IR-12 (j) import-images --verify-only after restore",
		importImagesTimeout, execOptions{}, "--verify-only")
	if v := importRunViolations(back.importOutput, lock, wantImport{Outcome: "verified", VerifyOnly: true}); back.Code != 0 || len(v) > 0 {
		t.Fatalf("IR-12 (j): after restoring %s, import-images --verify-only exited %d: %s\n%s",
			containerdConfigPath, back.Code, strings.Join(v, "; "), trimForLog(back.Out))
	}
	restored := reportLineFor(back.Out, verifierreport.CheckRegistryDeprecations)
	if !strings.Contains(restored, factNeedle(verifierreport.CheckRegistryDeprecations, verifierreport.ResultOK)) {
		t.Fatalf("IR-12 (j): with the mirrors table removed and containerd restarted, "+
			"registry_deprecations did not go back to ok:\n%s\n\nEither the config was not restored, or "+
			"the daemon reports a deprecation its fresh instance never registered -- in which case this "+
			"fact is stuck on and reports a bypass that is no longer there\n%s", restored, trimForLog(back.Out))
	}
	t.Logf("IR-12 (j): with the config restored the fact reads ok again -- the flip tracked the " +
		"daemon's configuration, not the node")
}

// withoutRegistryConfigPath removes the registry config_path assignment from a
// containerd config and reports how many lines it removed. It is a pure function
// over the file's text (no sed, no shell, nothing interpolated): the caller
// requires the count to be exactly one, so a config that spells the key
// differently fails loudly instead of leaving (j) silently measuring (h)'s
// state. Comment lines mentioning the key are untouched -- they do not start
// with it once indentation is trimmed.
func withoutRegistryConfigPath(config string) (string, int) {
	lines := strings.Split(config, "\n")
	keep := make([]string, 0, len(lines))
	removed := 0
	for _, line := range lines {
		if s := strings.TrimSpace(line); strings.HasPrefix(s, "config_path") && strings.Contains(s, "=") {
			removed++
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "\n"), removed
}

// selfReportFreshnessDiagnosis reads the two numbers the self-report's freshness
// gate compares, for a failure message.
//
// It exists because of a specific, real and non-obvious behavior: every
// config-file fact renders UNOBSERVED unless /etc/containerd/config.toml is
// STRICTLY OLDER than containerd's start. Second resolution cannot order a write
// and a start that share a second, and the report will not render doubt as ok.
// So anything that edits the config or restarts containerd immediately before
// reading the report sees nine of the twelve facts come back unobserved with
// nothing else wrong at all -- a failure that is almost impossible to read
// without these two numbers in front of it.
//
// Best effort by design: this is a diagnostic inside an already-failing
// assertion, so an unreadable instrument is described rather than fatal. It
// deliberately does not re-derive the gate's verdict -- that would put a second
// implementation of the predicate in the harness.
func selfReportFreshnessDiagnosis(t *testing.T, nc *nodeContainer) string {
	t.Helper()
	// Read the status directly from the exec, never through a pipe: a `; echo
	// exit=$?` or a trailing `tail` reports its own status, not the command's.
	mtime := func(what, path string) string {
		stdout, stderr, err := nc.ExecStdoutTimeout(dockerTimeout, binStat, "-c", "%Y", path)
		if err != nil {
			return what + "=<unreadable: " + strings.TrimSpace(stderr) + ">"
		}
		return what + "=" + strings.TrimSpace(stdout)
	}
	daemon := "containerd start=<MainPID unreadable>"
	pid, _, err := nc.ExecStdoutTimeout(dockerTimeout, hostexec.SystemctlPath,
		"show", "containerd", "--property=MainPID", "--value")
	if p := strings.TrimSpace(pid); err == nil && p != "" && p != "0" {
		daemon = mtime("containerd start (/proc/"+p+" mtime)", "/proc/"+p)
	}
	return "V7 freshness gate inputs: " + mtime("config.toml mtime", containerdConfigPath) + " " + daemon +
		" -- every config-file fact renders unobserved unless the config mtime is STRICTLY LESS than " +
		"containerd's start, so a config edit or a containerd restart in the same second as this read " +
		"turns nine of the twelve facts unobserved with nothing else wrong"
}

// pullRef pulls ref through the CRI and returns stdout and stderr joined, plus
// the error. Joining matters and is not laziness: the verifier writes its reason
// to STDOUT (that is where containerd reads it), while crictl reports the
// resulting failure on STDERR. An assertion that searched only one of them would
// look for the refusal text in the wrong stream and never match -- which is
// exactly how this test failed the first time it ran.
func pullRef(t *testing.T, nc *nodeContainer, ref string) (string, error) {
	t.Helper()
	stdout, stderr, err := nc.ExecStdoutTimeout(pullTimeout, binCrictl,
		"--runtime-endpoint", criEndpoint, "--image-endpoint", criEndpoint, "pull", ref)
	return strings.TrimSpace(stdout + "\n" + stderr), err
}

// assertDriftIsRefused is IR-12 (f). It substitutes the pinned index digest in
// the node's images.lock, requires the SAME pull that just succeeded to be
// refused with the verifier's own name and reason, then restores the lock and
// requires the node to be healthy again.
func assertDriftIsRefused(t *testing.T, nc *nodeContainer, lock imagesLock, pinned imagesLockItem) {
	t.Helper()

	// A different, valid, same-length digest, so the document stays canonical.
	substituted := "sha256:" + strings.Repeat("a", 64)
	if pinned.Digest == substituted {
		t.Fatalf("IR-12 (f): the substitute digest collides with the real one")
	}
	tampered := lock
	tampered.Images = make([]imagesLockItem, len(lock.Images))
	copy(tampered.Images, lock.Images)
	for i := range tampered.Images {
		if tampered.Images[i].Ref == pinned.Ref {
			// Both pinned values must move: the verifier accepts the index OR
			// this platform's manifest digest, per entry, so leaving either in
			// place would let the pull through and the control would look broken
			// when it is in fact correct.
			tampered.Images[i].Digest = substituted
			tampered.Images[i].ManifestDigest = "sha256:" + strings.Repeat("b", 64)
		}
	}
	rendered, err := renderImagesLock(tampered)
	if err != nil {
		t.Fatalf("IR-12 (f): render the tampered lock: %v", err)
	}
	original, err := renderImagesLock(lock)
	if err != nil {
		t.Fatalf("IR-12 (f): render the original lock: %v", err)
	}
	t.Cleanup(func() { nc.WriteFile(t, imagesLockPath, original, "0644") })
	nc.WriteFile(t, imagesLockPath, rendered, "0644")

	// Prove the tampered lock is still READABLE by the verifier before reading
	// a refusal as evidence of policy: if the file were merely unparseable the
	// verifier would fail OPEN, and a refusal below would have another cause.
	direct, _, _ := nc.ExecStdoutTimeout(verifierProbeTimeout, imageverifier.InstalledPath,
		"-name", pinned.Ref, "-digest", pinned.Digest,
		"-stdin-media-type", "application/vnd.oci.descriptor.v1+json")
	if !strings.Contains(direct, "REFUSED") || !strings.Contains(direct, substituted) {
		t.Fatalf("IR-12 (f): invoked directly with the tampered lock, the verifier did not refuse "+
			"%s and name the substituted digest; it may be failing open instead of enforcing.\n"+
			"stdout: %s", pinned.Ref, trimForLog(direct))
	}

	out, err := pullRef(t, nc, pinned.Ref)
	if err == nil {
		t.Fatalf("IR-12 (f): %s still pulled with its pinned digests substituted. The verifier is "+
			"NOT in the pull path -- a bypass (a registry.mirrors/configs/auths table, "+
			"use_local_image_pull, or a reverted bin_dir) would look exactly like this.\n%s",
			pinned.Ref, trimForLog(out))
	}
	// The refusal must be attributable to US. Without this the test would pass
	// on any pull failure at all, including a network error, which is the
	// difference between proving a control and proving the weather.
	for _, want := range []string{imageverifier.BinName, "REFUSED", substituted, "R-IMGPROV"} {
		if !strings.Contains(out, want) {
			t.Fatalf("IR-12 (f): the pull failed but the error does not contain %q, so the refusal "+
				"cannot be attributed to the image verifier:\n%s", want, trimForLog(out))
		}
	}
	t.Logf("IR-12 (f): with the pin substituted, the pull was refused by %s and the CRI error "+
		"carried our reason", imageverifier.BinName)

	// Restore now (not only via t.Cleanup) and prove the node recovered, so a
	// later assertion cannot inherit a broken pin.
	nc.WriteFile(t, imagesLockPath, original, "0644")
	if out, err := pullRef(t, nc, pinned.Ref); err != nil {
		t.Fatalf("IR-12 (f): %s still refused after restoring images.lock: %v\n%s",
			pinned.Ref, err, trimForLog(out))
	}
	t.Logf("IR-12 (f): with the lock restored, %s pulls again -- the refusal tracked the pin, "+
		"not the node", pinned.Ref)
}

// grepLines returns the lines of s containing substr, for error messages that
// would otherwise dump a whole containerd config.
func grepLines(s, substr string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, substr) {
			keep = append(keep, strings.TrimSpace(line))
		}
	}
	return strings.Join(keep, "\n")
}

// execBoundedOut runs argv in the node, bounded, and fails the test on error,
// returning stdout. Every call site passes an absolute path (ADR-1-A1, E-B7):
// the image PATH puts /usr/local first and other scenarios plant shims there.
func execBoundedOut(t *testing.T, nc *nodeContainer, argv ...string) string {
	t.Helper()
	out, _, err := nc.ExecStdoutTimeout(dockerTimeout, argv...)
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, trimForLog(out))
	}
	return out
}
