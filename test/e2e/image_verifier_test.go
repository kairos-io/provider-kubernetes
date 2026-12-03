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
	"strings"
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
func assertMirrorsCannotSilentlyBypass(t *testing.T, nc *nodeContainer) {
	t.Helper()

	const containerdConfig = "/etc/containerd/config.toml"
	original, _, err := nc.ExecStdoutTimeout(dockerTimeout, binCat, containerdConfig)
	if err != nil {
		t.Fatalf("IR-12 (h): could not read %s: %v", containerdConfig, err)
	}
	restore := func() {
		nc.WriteFile(t, containerdConfig, original, "0644")
		if out, err := nc.execErr(hostexec.SystemctlPath, "restart", "containerd"); err != nil {
			t.Fatalf("IR-12 (h): could not restart containerd after restoring %s: %v\n%s",
				containerdConfig, err, trimForLog(out))
		}
	}
	t.Cleanup(restore)

	nc.WriteFile(t, containerdConfig, original+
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
