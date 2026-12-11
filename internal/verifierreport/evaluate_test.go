package verifierreport

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
)

func TestEvaluateAllGoodIsTwelveOK(t *testing.T) {
	r := Evaluate(goodInputs())
	if len(r.Findings) != 12 || r.Summary.Facts != 12 {
		t.Fatalf("want twelve facts, got %d", len(r.Findings))
	}
	for _, f := range r.Findings {
		if f.Result != ResultOK {
			t.Errorf("%s = %s (%s), want ok", f.Check, f.Result, f.Detail)
		}
	}
	want := []Check{CheckBinDir, CheckMaxVerifiers, CheckPerVerifierTimeout, CheckBinDirEntry,
		CheckUseLocalImagePull, CheckMaxConcurrentDownloads,
		CheckDisableSnapshotAnnotations, CheckDiscardUnpackedLayers, CheckImagePullWithSyncFS,
		CheckVerifierPluginNotDisabled, CheckRegistryDeprecations, CheckLegacyBinDir}
	for i, c := range want {
		if r.Findings[i].Check != c {
			t.Fatalf("position %d is %s, want %s", i, r.Findings[i].Check, c)
		}
	}
	if r.Summary.OK != 12 || r.Summary.Level() != LevelInfo || r.Summary.Dump != "ok" || r.Summary.Deprecations != "ok" {
		t.Fatalf("summary = %+v", r.Summary)
	}
}

// mutate returns inputs with one fact altered into the given result.
type mutation struct {
	name   string
	check  Check
	want   Result
	mutate func(*Inputs)
}

func cri(key, val string) func(*Inputs) {
	return func(in *Inputs) {
		m := criDefaults()
		if val == "\x00" {
			delete(m, key)
		} else {
			m[key] = val
		}
		in.Dump.Stdout = dumpText(m, imageverifier.BinDir)
	}
}

func entry(f func(*EntryFact)) func(*Inputs) {
	return func(in *Inputs) {
		d := goodDir()
		f(&d.Entries[0])
		in.BinDir = d
	}
}

type gateMutation struct {
	name string
	// wantCaveat is true for the branches that close the gate on an ORDERING
	// observation, which are the ones that must carry UnorderedCaveat.
	wantCaveat bool
	mutate     func(*Freshness)
}

// gateFreshnessMutations closes the freshness gate by every route it has, so the
// gate-closed text is covered by the value-cap guard and the banned-token scan.
//
// These are deliberately NOT in evalMutations: closing the gate downgrades EVERY
// config-file fact at once, which is precisely what the per-fact isolation check
// in TestEvaluateEveryFactReachesAllThreeResults forbids. That incompatibility is why
// the cap guard had no freshness coverage, and why a 282-byte detail shipped.
func gateFreshnessMutations() []gateMutation {
	return []gateMutation{
		{"plain ordering", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 205, 200, 200
		}},
		{"same second", true, func(f *Freshness) { f.ConfigMtime.Unix = 200 }},
		{"estimates disagree", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 206, 206, 200
		}},
		{"estimates disagree by 35 days (measured)", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 1796385576, 1793491224, 1796565234
			f.Now.Unix = 1796565240
		}},
		{"future mtime (stale RTC, pre-step)", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 1796385576, 1793491224, 1793491224
			f.Now.Unix = 1793491230
		}},
		// Maximal digit counts in both variable branches: the cap guard must hold
		// for a delta far larger than any real clock skew, not just a plausible one.
		{"future mtime by an absurd skew", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 1<<62, 1, 1
			f.Now.Unix = 2
		}},
		{"estimates disagree by an absurd amount", true, func(f *Freshness) {
			f.ConfigMtime.Unix, f.ProcMtime.Unix, f.StatStart.Unix = 10, 1<<62, 1
			f.Now.Unix = 1 << 62
		}},
		{"stamps unavailable", false, func(f *Freshness) { f.ProcMtime, f.StatStart = Stamp{}, Stamp{} }},
		{"cmdline unreadable", false, func(f *Freshness) { f.CmdlineOK = false }},
		{"different config path", false, func(f *Freshness) {
			f.Cmdline = []string{"/usr/bin/containerd", "--config", "/tmp/evil.toml"}
		}},
	}
}

func evalMutations() []mutation {
	ms := []mutation{
		{"bin_dir other", CheckBinDir, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = dumpText(criDefaults(), LegacyBinDir)
		}},
		{"bin_dir is the file path not the dir", CheckBinDir, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = dumpText(criDefaults(), imageverifier.InstalledPath)
		}},
		{"bin_dir table missing", CheckBinDir, ResultUnobserved, func(in *Inputs) {
			in.Dump.Stdout = dumpText(criDefaults(), "\x00")
		}},
		{"entry kind symlink", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Kind = KindSymlink })},
		{"entry uid 1000", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.UID = 1000 })},
		{"entry mode 0775", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Perm = 0o775 })},
		{"entry mode 0750", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Perm = 0o750 })},
		{"entry setuid", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Perm = 0o4755 })},
		{"entry setgid", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Perm = 0o2755 })},
		{"entry renamed", CheckBinDirEntry, ResultUnexpected, entry(func(e *EntryFact) { e.Name = "other" })},
		{"entry lstat failed", CheckBinDirEntry, ResultUnobserved, entry(func(e *EntryFact) { e.State = PathUnobservable })},
		{"entry owner unavailable", CheckBinDirEntry, ResultUnobserved, entry(func(e *EntryFact) { e.UIDOK = false })},
		{"two entries", CheckBinDirEntry, ResultUnexpected, func(in *Inputs) {
			in.BinDir.Entries = append(in.BinDir.Entries, in.BinDir.Entries[0])
		}},
		{"no entries", CheckBinDirEntry, ResultUnexpected, func(in *Inputs) { in.BinDir.Entries = nil }},
		{"bin_dir is a symlink", CheckBinDirEntry, ResultUnexpected, func(in *Inputs) { in.BinDir.Kind = KindSymlink }},
		{"bin_dir absent", CheckBinDirEntry, ResultUnexpected, func(in *Inputs) { in.BinDir = DirFact{State: PathAbsent} }},
		{"bin_dir unreadable", CheckBinDirEntry, ResultUnobserved, func(in *Inputs) { in.BinDir.Listed = false }},
		{"bin_dir lstat failed", CheckBinDirEntry, ResultUnobserved, func(in *Inputs) { in.BinDir = DirFact{State: PathUnobservable} }},

		{"use_local true", CheckUseLocalImagePull, ResultUnexpected, cri("use_local_image_pull", "true")},
		{"use_local absent", CheckUseLocalImagePull, ResultUnobserved, cri("use_local_image_pull", "\x00")},
		{"max_concurrent 8", CheckMaxConcurrentDownloads, ResultUnexpected, cri("max_concurrent_downloads", "8")},
		{"max_concurrent absent from CRI table only", CheckMaxConcurrentDownloads, ResultUnobserved, cri("max_concurrent_downloads", "\x00")},
		{"snapshot annotations false", CheckDisableSnapshotAnnotations, ResultUnexpected, cri("disable_snapshot_annotations", "false")},
		{"snapshot annotations absent", CheckDisableSnapshotAnnotations, ResultUnobserved, cri("disable_snapshot_annotations", "\x00")},
		{"discard true", CheckDiscardUnpackedLayers, ResultUnexpected, cri("discard_unpacked_layers", "true")},
		{"discard absent", CheckDiscardUnpackedLayers, ResultUnobserved, cri("discard_unpacked_layers", "\x00")},
		{"sync_fs true", CheckImagePullWithSyncFS, ResultUnexpected, cri("image_pull_with_sync_fs", "true")},
		{"sync_fs absent", CheckImagePullWithSyncFS, ResultUnobserved, cri("image_pull_with_sync_fs", "\x00")},

		{"max_verifiers zero", CheckMaxVerifiers, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "max_verifiers = 10", "max_verifiers = 0", 1)
		}},
		{"max_verifiers absent", CheckMaxVerifiers, ResultUnobserved, func(in *Inputs) { in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "max_verifiers = 10", "", 1) }},
		{"per_verifier_timeout changed", CheckPerVerifierTimeout, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "per_verifier_timeout = '10s'", "per_verifier_timeout = '1ns'", 1)
		}},
		{"per_verifier_timeout absent", CheckPerVerifierTimeout, ResultUnobserved, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "per_verifier_timeout = '10s'", "", 1)
		}},
		{"plugin disabled (single quoted)", CheckVerifierPluginNotDisabled, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "disabled_plugins = ['io.containerd.internal.v1.opt']", "disabled_plugins = ['io.containerd.image-verifier.v1.bindir', 'io.containerd.internal.v1.opt']", 1)
		}},
		{"plugin disabled (multi-line double quoted)", CheckVerifierPluginNotDisabled, ResultUnexpected, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "disabled_plugins = ['io.containerd.internal.v1.opt']", "disabled_plugins = [\n  \"io.containerd.internal.v1.opt\", # c\n  \"io.containerd.image-verifier.v1.bindir\",\n]", 1)
		}},
		{"disabled_plugins absent", CheckVerifierPluginNotDisabled, ResultUnobserved, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "disabled_plugins = ['io.containerd.internal.v1.opt']", "", 1)
		}},
		{"disabled_plugins not an array", CheckVerifierPluginNotDisabled, ResultUnobserved, func(in *Inputs) {
			in.Dump.Stdout = strings.Replace(in.Dump.Stdout, "disabled_plugins = ['io.containerd.internal.v1.opt']", "disabled_plugins = 'x'", 1)
		}},
		{"deprecation mirrors", CheckRegistryDeprecations, ResultUnexpected, func(in *Inputs) {
			in.Deprecations.Stdout = "ID  LAST OCCURRENCE  MESSAGE\n" + deprecationMirrors + " now msg\n"
		}},
		{"deprecations tool failed", CheckRegistryDeprecations, ResultUnobserved, func(in *Inputs) {
			in.Deprecations = ExecOutput{Failure: FailureExit}
		}},

		{"legacy populated", CheckLegacyBinDir, ResultUnexpected, func(in *Inputs) {
			in.LegacyBinDir = DirFact{State: PathPresent, Kind: KindDirectory, Listed: true, Count: 2}
		}},
		{"legacy empty dir", CheckLegacyBinDir, ResultUnexpected, func(in *Inputs) {
			in.LegacyBinDir = DirFact{State: PathPresent, Kind: KindDirectory, Listed: true}
		}},
		{"legacy symlink", CheckLegacyBinDir, ResultUnexpected, func(in *Inputs) {
			in.LegacyBinDir = DirFact{State: PathPresent, Kind: KindSymlink}
		}},
		{"legacy lstat failed", CheckLegacyBinDir, ResultUnobserved, func(in *Inputs) {
			in.LegacyBinDir = DirFact{State: PathUnobservable}
		}},
	}
	return ms
}

// TestEvaluateEveryFactCanBeUnexpectedAndUnobserved covers all three results
// for all nine facts (ok is the all-good case above plus the control rows).
func TestEvaluateEveryFactReachesAllThreeResults(t *testing.T) {
	seen := map[Check]map[Result]bool{}
	for _, c := range []Check{CheckBinDir, CheckBinDirEntry, CheckUseLocalImagePull, CheckMaxConcurrentDownloads,
		CheckDisableSnapshotAnnotations, CheckDiscardUnpackedLayers, CheckImagePullWithSyncFS,
		CheckRegistryDeprecations, CheckLegacyBinDir, CheckMaxVerifiers, CheckPerVerifierTimeout,
		CheckVerifierPluginNotDisabled} {
		seen[c] = map[Result]bool{ResultOK: Evaluate(goodInputs()).Findings != nil}
	}
	for _, m := range evalMutations() {
		t.Run(m.name, func(t *testing.T) {
			in := goodInputs()
			m.mutate(&in)
			r := Evaluate(in)
			got := find(r, m.check)
			if got.Result != m.want {
				t.Fatalf("%s = %s (%q), want %s", m.check, got.Result, got.Detail, m.want)
			}
			seen[m.check][got.Result] = true
			// The mutation must not leak into any other fact's result.
			for _, f := range r.Findings {
				sameTable := m.name == "bin_dir table missing" && (f.Check == CheckMaxVerifiers || f.Check == CheckPerVerifierTimeout)
				if f.Check != m.check && !sameTable && f.Result != ResultOK {
					t.Errorf("mutating %s changed %s to %s", m.check, f.Check, f.Result)
				}
			}
		})
	}
	for c, rs := range seen {
		for _, want := range []Result{ResultOK, ResultUnexpected, ResultUnobserved} {
			if !rs[want] {
				t.Errorf("%s never reached %s", c, want)
			}
		}
	}
}

func TestBinDirWantIsTheDirectoryNotTheInstalledFile(t *testing.T) {
	f, ok := ConfigFactFor(CheckBinDir)
	if !ok || f.Want != imageverifier.BinDir || f.Want == imageverifier.InstalledPath {
		t.Fatalf("bin_dir want = %q, want the directory %q", f.Want, imageverifier.BinDir)
	}
	if got := find(Evaluate(goodInputs()), CheckBinDir); got.Result != ResultOK {
		t.Fatalf("a correctly configured node reports bin_dir %s: %+v", got.Result, got)
	}
}

func TestSharedTableIsTableScopedAndCopied(t *testing.T) {
	facts := ConfigFacts()
	if len(facts) != 8 {
		t.Fatalf("want eight table-scoped config-file facts, got %d", len(facts))
	}
	for _, f := range facts {
		if f.Table == "" || f.Key == "" || f.Want == "" {
			t.Errorf("incomplete entry %+v", f)
		}
		if f.Check == CheckMaxConcurrentDownloads && f.Table != TableCRIImages {
			t.Errorf("max_concurrent_downloads must be read from the CRI images table only")
		}
	}
	facts[0].Want = "tampered"
	if ConfigFacts()[0].Want == "tampered" {
		t.Fatal("ConfigFacts must return a copy")
	}
}

func TestInertDuplicateCannotSatisfyTheCRIKnob(t *testing.T) {
	// The transfer-service table still says 3; the CRI one was tuned to 8. A
	// whole-text match for "max_concurrent_downloads = 3" would be satisfied.
	in := goodInputs()
	m := criDefaults()
	m["max_concurrent_downloads"] = "8"
	in.Dump.Stdout = dumpText(m, imageverifier.BinDir)
	if !strings.Contains(in.Dump.Stdout, "max_concurrent_downloads = 3") {
		t.Fatal("fixture lost the inert occurrence")
	}
	if got := find(Evaluate(in), CheckMaxConcurrentDownloads); got.Result != ResultUnexpected || got.Observed != "8" {
		t.Fatalf("got %+v", got)
	}
}

func TestAmbiguousKeyInOneTableIsUnobservedNeverPicked(t *testing.T) {
	for _, dup := range []string{"use_local_image_pull = true", "use_local_image_pull = false"} {
		in := goodInputs()
		in.Dump.Stdout = dumpText(criDefaults(), imageverifier.BinDir, dup)
		got := find(Evaluate(in), CheckUseLocalImagePull)
		if got.Result != ResultUnobserved || !strings.Contains(got.Detail, "ambiguous") || got.Observed != "" {
			t.Errorf("dup %q: %+v", dup, got)
		}
	}
}

func TestUnobservedNeverRendersOKAndFailureModesNeverReachOK(t *testing.T) {
	modes := []struct {
		name   string
		mutate func(*Inputs)
	}{
		{"dump binary absent", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureAbsent} }},
		{"dump non-zero exit", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureExit} }},
		{"dump timeout", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureTimeout} }},
		{"dump over cap", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureOutputCap} }},
		{"dump other failure", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureOther} }},
		{"dump does not parse", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureNone, Stdout: "\x00\x01 not toml [[[ ="} }},
		{"dump empty with exit 0", func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureNone} }},
		{"keys absent", func(in *Inputs) {
			in.Dump = ExecOutput{Failure: FailureNone, Stdout: "[plugins.'io.containerd.cri.v1.images']\n"}
		}},
		{"keys ambiguous", func(in *Inputs) {
			in.Dump.Stdout = dumpText(criDefaults(), imageverifier.BinDir,
				"use_local_image_pull = false", "max_concurrent_downloads = 3",
				"disable_snapshot_annotations = true", "discard_unpacked_layers = false", "image_pull_with_sync_fs = false")
		}},
		{"daemon down (no MainPID)", func(in *Inputs) { in.Freshness = Freshness{ConfigMtime: Stamp{100, true}} }},
		{"proc unreadable", func(in *Inputs) { in.Freshness.ProcMtime = Stamp{} }},
		{"config mtime unavailable", func(in *Inputs) { in.Freshness.ConfigMtime = Stamp{} }},
		{"cmdline unreadable", func(in *Inputs) { in.Freshness.CmdlineOK = false }},
		{"config newer", func(in *Inputs) { in.Freshness.ConfigMtime = Stamp{300, true} }},
	}
	cfg := map[Check]bool{}
	for _, f := range ConfigFacts() {
		cfg[f.Check] = true
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			in := goodInputs()
			m.mutate(&in)
			rep := Evaluate(in)
			rec := render(rep)
			for i, f := range rep.Findings {
				if m.name == "keys ambiguous" && (f.Check == CheckBinDir || f.Check == CheckMaxVerifiers || f.Check == CheckPerVerifierTimeout) {
					continue // that mode duplicates only the CRI table's keys
				}
				if cfg[f.Check] && f.Result == ResultOK {
					t.Errorf("config-file fact %s rendered ok on an unusable instrument: %s", f.Check, rec.lines[i])
				}
				if f.Result == ResultUnobserved && strings.Contains(rec.lines[i], "result=ok") {
					t.Errorf("unobserved line contains result=ok: %s", rec.lines[i])
				}
				if f.Result == ResultUnobserved && f.Observed != "" {
					t.Errorf("unobserved %s carries an observed value %q", f.Check, f.Observed)
				}
			}
			if rep.Summary.Level() == LevelInfo {
				t.Error("a report with unobserved facts must not summarize at Info")
			}
		})
	}
	for _, f := range []Failure{FailureAbsent, FailureExit, FailureTimeout, FailureOutputCap, FailureOther} {
		in := goodInputs()
		in.Deprecations = ExecOutput{Failure: f, Stdout: ""}
		if got := find(Evaluate(in), CheckRegistryDeprecations); got.Result != ResultUnobserved {
			t.Errorf("deprecations %s -> %s", f, got.Result)
		}
	}
}

func TestDeprecations(t *testing.T) {
	cases := []struct {
		name      string
		out       ExecOutput
		want      Result
		observed  string
		mustHave  []string
		mustNotIn []string
	}{
		{"empty and exit 0", ExecOutput{Failure: FailureNone}, ResultOK, "none-reported", []string{"no cri-registry-mirrors/configs/auths deprecation was reported by the running daemon"}, nil},
		{"empty and exit 1", ExecOutput{Failure: FailureExit}, ResultUnobserved, "", nil, nil},
		{"one id", ExecOutput{Failure: FailureNone, Stdout: "ID\tLAST OCCURRENCE\tMESSAGE\n" + deprecationMirrors + "\t1s\tSECRET-COLUMN\n"}, ResultUnexpected, "cri-registry-mirrors", nil, []string{"SECRET-COLUMN", "io.containerd.deprecation"}},
		{"two ids", ExecOutput{Failure: FailureNone, Stdout: deprecationConfigs + " a\n" + deprecationAuths + " b\n"}, ResultUnexpected, "cri-registry-configs,cri-registry-auths", nil, nil},
		{"unrelated deprecation", ExecOutput{Failure: FailureNone, Stdout: "io.containerd.deprecation/pull-schema-1-image x y\n"}, ResultOK, "none-reported", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := goodInputs()
			in.Deprecations = c.out
			rep := Evaluate(in)
			got := find(rep, CheckRegistryDeprecations)
			if got.Result != c.want || got.Observed != c.observed {
				t.Fatalf("got %+v", got)
			}
			line := strings.Join(render(rep).lines, "\n")
			for _, s := range c.mustHave {
				if !strings.Contains(line, s) {
					t.Errorf("missing %q", s)
				}
			}
			for _, s := range c.mustNotIn {
				if strings.Contains(line, s) {
					t.Errorf("leaked %q from tool output", s)
				}
			}
		})
	}
}

func TestFreshnessQualifier(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Freshness)
		wantOK bool
		detail string
	}{
		{"config older than daemon", func(f *Freshness) {}, true, ""},
		{"config newer than daemon", func(f *Freshness) {
			f.ConfigMtime.Unix = 1796217607
			f.ProcMtime.Unix = 1796217602
			f.StatStart.Unix = 1796217602
			f.Now.Unix = 1796217610 // clock ahead of the mtime: a real edit looks like this
		}, false, "not earlier than containerd's start"},
		{"same second is doubt", func(f *Freshness) { f.ConfigMtime.Unix = 200 }, false, "shares its second"},
		{"MainPID unavailable", func(f *Freshness) { f.ProcMtime = Stamp{}; f.StatStart = Stamp{} }, false, "unavailable"},
		{"/proc/pid unreadable", func(f *Freshness) { f.ProcMtime = Stamp{} }, false, "unavailable"},
		// The minimum is still taken (the gate closes), but the two estimates are
		// 450s apart, so the reason reported is the disagreement, not an edit.
		{"stat-derived start can only lower the estimate", func(f *Freshness) { f.ProcMtime.Unix = 500; f.StatStart.Unix = 50 }, false, "differ by about 450s"},
		// Measured on a real node booted with its RTC 35 days behind, with the
		// report running AFTER timesyncd stepped: nine config-file facts went
		// unobserved while nothing had been edited. The verdict stays unobserved;
		// the detail must not accuse anyone.
		{"clock stepped before the report (real measurement)", func(f *Freshness) {
			f.ConfigMtime.Unix = 1796385576 // 2026-12-04 11:59:36, the image's config.toml
			f.ProcMtime.Unix = 1793491224   // 2026-11-01 00:00:24, the stale clock at start
			f.StatStart.Unix = 1796565234   // 2026-12-06 13:53:54, btime recomputed post-sync
			f.Now.Unix = 1796565240         // the report ran after the step
		}, false, "differ by about 3074010s"},
		// THE SIBLING RACE, and the one the disagreement branch cannot catch: the
		// report runs BEFORE timesyncd steps, so btime comes off the same wrong
		// clock as the /proc mtime and the two estimates AGREE. Only the config
		// mtime being in the future relative to this boot's clock reveals it.
		// Without this branch the report falls through to the plain ordering
		// observation, which is the false accusation this whole gate exists to
		// avoid. The import unit has no ordering against time-sync.target, so
		// this race is at least as likely as the measured one.
		{"stale RTC, report runs before the clock is stepped", func(f *Freshness) {
			f.ConfigMtime.Unix = 1796385576 // image-baked, 2026-12-04
			f.ProcMtime.Unix = 1793491224   // stale clock at start, 2026-11-01
			f.StatStart.Unix = 1793491224   // SAME wrong clock: the estimates agree
			f.Now.Unix = 1793491230         // still stale when the report ran
		}, false, "in the future relative to this boot's clock"},
		{"a future mtime is reported ahead of a disagreement", func(f *Freshness) {
			f.ConfigMtime.Unix = 1796385576
			f.ProcMtime.Unix = 1793491224
			f.StatStart.Unix = 1700000000 // also disagreeing, but the future mtime is more specific
			f.Now.Unix = 1793491230
		}, false, "in the future relative to this boot's clock"},
		{"no clock reading falls back to the ordering observation", func(f *Freshness) {
			f.ConfigMtime.Unix = 205
			f.ProcMtime.Unix = 200
			f.StatStart.Unix = 200
			f.Now = Stamp{}
		}, false, "not earlier than containerd's start"},
		{"disagreement within the slack keeps the plain reason", func(f *Freshness) {
			f.ConfigMtime.Unix = 205
			f.ProcMtime.Unix = 205
			f.StatStart.Unix = 200
		}, false, "not earlier than containerd's start"},
		{"disagreement one second over the slack switches the reason", func(f *Freshness) {
			f.ConfigMtime.Unix = 206
			f.ProcMtime.Unix = 206
			f.StatStart.Unix = 200
		}, false, "differ by about 6s"},
		{"stat-derived unavailable falls back to proc mtime", func(f *Freshness) { f.StatStart = Stamp{} }, true, ""},
		{"--config elsewhere", func(f *Freshness) { f.Cmdline = []string{"/usr/bin/containerd", "--config", "/tmp/evil.toml"} }, false, "different config path"},
		{"--config= elsewhere", func(f *Freshness) { f.Cmdline = []string{"/usr/bin/containerd", "--config=/tmp/evil.toml"} }, false, "different config path"},
		{"-c elsewhere", func(f *Freshness) { f.Cmdline = []string{"/usr/bin/containerd", "-c", "/tmp/evil.toml"} }, false, "different config path"},
		{"--config with no value", func(f *Freshness) { f.Cmdline = []string{"/usr/bin/containerd", "--config"} }, false, "different config path"},
		{"--config default path", func(f *Freshness) { f.Cmdline = []string{"/usr/bin/containerd", "--config", ConfigPath} }, true, ""},
		{"cmdline unreadable", func(f *Freshness) { f.CmdlineOK = false }, false, "command line is unreadable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := goodInputs()
			c.mutate(&in.Freshness)
			rep := Evaluate(in)
			for _, f := range ConfigFacts() {
				got := find(rep, f.Check)
				if c.wantOK && got.Result != ResultOK {
					t.Errorf("%s = %s (%s)", f.Check, got.Result, got.Detail)
				}
				if !c.wantOK && (got.Result != ResultUnobserved || !strings.Contains(got.Detail, c.detail)) {
					t.Errorf("%s = %s (%q), want unobserved containing %q", f.Check, got.Result, got.Detail, c.detail)
				}
			}
			// The filesystem and daemon facts do not depend on the config file.
			if find(rep, CheckLegacyBinDir).Result != ResultOK || find(rep, CheckBinDirEntry).Result != ResultOK ||
				find(rep, CheckRegistryDeprecations).Result != ResultOK {
				t.Error("freshness must only gate config-file facts")
			}
		})
	}
}

func TestUseLocalImagePullAlwaysCarriesItsCaveat(t *testing.T) {
	variants := []func(*Inputs){
		func(*Inputs) {},
		cri("use_local_image_pull", "true"),
		cri("use_local_image_pull", "\x00"),
		func(in *Inputs) { in.Dump = ExecOutput{Failure: FailureTimeout} },
		func(in *Inputs) { in.Freshness.ConfigMtime = Stamp{999, true} },
		func(in *Inputs) {
			in.Dump.Stdout = dumpText(criDefaults(), imageverifier.BinDir, "use_local_image_pull = true")
		},
	}
	for i, v := range variants {
		in := goodInputs()
		v(&in)
		rec := render(Evaluate(in))
		n := 0
		for _, l := range rec.lines {
			if strings.Contains(l, "check=use_local_image_pull ") {
				n++
				if !strings.Contains(l, UseLocalImagePullCaveat) {
					t.Errorf("variant %d: caveat missing: %s", i, l)
				}
			} else if strings.Contains(l, "image-pull fallback") {
				t.Errorf("variant %d: caveat leaked onto another line: %s", i, l)
			}
		}
		if n != 1 {
			t.Errorf("variant %d: %d lines for use_local_image_pull", i, n)
		}
	}
}

// TestGateClosedTextReachesTheJournalIntact is the regression guard for a defect
// this gate shipped once: the VERDICT was right and the TEXT was wrong. A
// gate-closed detail measured 282 bytes against the 256-byte value cap, so
// safeValue cut it at "this is NOT evidence " -- dropping the clause that
// carried its entire meaning, on nine facts at once, on exactly the boot it had
// been written for. Nothing failed, because the existing cap guard walks only
// evalMutations, which cannot contain a freshness mutation.
//
// So this asserts through the RENDERED LINE, not Finding.Detail: what the
// operator reads is the only thing that counts.
func TestGateClosedTextReachesTheJournalIntact(t *testing.T) {
	for _, gm := range gateFreshnessMutations() {
		t.Run(gm.name, func(t *testing.T) {
			in := goodInputs()
			gm.mutate(&in.Freshness)
			rep := Evaluate(in)
			rec := render(rep)

			for _, cf := range ConfigFacts() {
				f := find(rep, cf.Check)
				if f.Result != ResultUnobserved {
					t.Fatalf("%s = %s, want unobserved (the gate must be closed)", cf.Check, f.Result)
				}
				if safeValue(f.Detail) != f.Detail {
					t.Errorf("%s: detail is %d bytes and the cap is %d, so it reaches the journal cut off: %q",
						cf.Check, len(f.Detail), maxValueBytes, f.Detail)
				}
				if gm.wantCaveat && f.Caveat == "" {
					t.Errorf("%s: an ordering observation must carry the ambiguity caveat", cf.Check)
				}
				if !gm.wantCaveat && strings.Contains(f.Caveat, UnorderedCaveat) {
					t.Errorf("%s: carries the ordering caveat but did not close on an ordering observation", cf.Check)
				}
			}

			// Every detail AND every caveat must appear whole in the line.
			for _, f := range rep.Findings {
				if f.Source != SourceConfigFile {
					continue
				}
				line := ""
				for _, l := range rec.lines {
					if strings.Contains(l, "check="+string(f.Check)+" ") {
						line = l
					}
				}
				if line == "" {
					t.Fatalf("%s: no rendered line", f.Check)
				}
				if !strings.Contains(line, f.Detail) {
					t.Errorf("%s: detail does not survive rendering\n  want: %q\n  line: %s", f.Check, f.Detail, line)
				}
				if f.Caveat != "" && !strings.Contains(line, f.Caveat) {
					t.Errorf("%s: caveat does not survive rendering\n  want: %q\n  line: %s", f.Check, f.Caveat, line)
				}
			}
		})
	}
}

// TestGateNeverTellsTheOperatorWhatNotToSuspect pins the rule the security
// review produced. Every input that selects a gate-closed branch is
// root-controllable, so a sentence that exonerates an edit is a sentence an
// attacker can summon by editing the config and moving the clock. The report
// may state the ambiguity; it must never resolve it for the operator.
func TestGateNeverTellsTheOperatorWhatNotToSuspect(t *testing.T) {
	// Phrasings that assert a cause the report cannot see, in either direction:
	// the exoneration an attacker would want, and the accusation a stale RTC
	// would trigger falsely.
	banned := []string{
		"NOT evidence",
		"not evidence",
		"was not edited",
		"the config changed",
		"the config was changed",
		"the config was edited",
		"the clock moved",
		"the wall clock moved",
	}
	for _, gm := range gateFreshnessMutations() {
		t.Run(gm.name, func(t *testing.T) {
			in := goodInputs()
			gm.mutate(&in.Freshness)
			for _, l := range render(Evaluate(in)).lines {
				for _, b := range banned {
					if strings.Contains(l, b) {
						t.Errorf("line asserts a cause the report cannot see (%q): %s", b, l)
					}
				}
			}
		})
	}
}

func TestNoBannedTokensInAnyRenderedLine(t *testing.T) {
	var all []Inputs
	for _, m := range evalMutations() {
		in := goodInputs()
		m.mutate(&in)
		all = append(all, in)
	}
	for _, gm := range gateFreshnessMutations() {
		in := goodInputs()
		gm.mutate(&in.Freshness)
		all = append(all, in)
	}
	all = append(all, goodInputs(), Inputs{}, Inputs{Dump: ExecOutput{Failure: FailureTimeout}, Deprecations: ExecOutput{Failure: FailureAbsent}})
	for _, f := range []Failure{FailureAbsent, FailureExit, FailureTimeout, FailureOutputCap, FailureOther} {
		in := goodInputs()
		in.Dump, in.Deprecations = ExecOutput{Failure: f}, ExecOutput{Failure: f}
		all = append(all, in)
	}
	for i, in := range all {
		rec := render(Evaluate(in))
		for _, l := range rec.lines {
			if m := bannedRe.FindString(l); m != "" {
				t.Errorf("input %d: banned token %q in %s", i, m, l)
			}
		}
	}
	// The constants themselves, which every run emits.
	for _, s := range []string{SummaryNote, ScopeNote, UseLocalImagePullCaveat} {
		if m := bannedRe.FindString(s); m != "" {
			t.Errorf("banned token %q in %q", m, s)
		}
	}
}

func TestLineShapeLevelsAndOrdering(t *testing.T) {
	in := goodInputs()
	rep := Evaluate(in)
	rec := render(rep)
	if len(rec.lines) != 15 {
		t.Fatalf("want 12 facts + config + scope + summary, got %d lines", len(rec.lines))
	}
	for i, l := range rec.lines[:12] {
		if !strings.HasPrefix(l, "verifier-report: check=") || !strings.Contains(l, " result=ok source=") {
			t.Errorf("line %d malformed: %s", i, l)
		}
		for _, k := range []string{" observed=", " want=", " detail="} {
			if strings.Count(l, k) != 1 {
				t.Errorf("line %d: key %q count != 1: %s", i, k, l)
			}
		}
		if rec.levels[i] != LevelInfo {
			t.Errorf("ok line at level %d", rec.levels[i])
		}
	}
	// The content line sits after the facts and before the scope line. It
	// carries no result= and no check=, so a grep for the facts cannot pick it
	// up and it cannot be mistaken for one of the twelve.
	cfgLine := rec.lines[12]
	if !strings.HasPrefix(cfgLine, "verifier-report: config=") {
		t.Fatalf("line 12 is not the content line: %s", cfgLine)
	}
	for _, forbidden := range []string{" result=", " check="} {
		if strings.Contains(cfgLine, forbidden) {
			t.Errorf("the content line must not be shaped like a fact (%q): %s", forbidden, cfgLine)
		}
	}
	if rec.levels[12] != LevelInfo {
		t.Errorf("a byte-identical config must log at info, got level %d", rec.levels[12])
	}
	for _, want := range []string{"config=image-baked", ConfigPath, ReferenceConfigPath, goodDigest, imageBakedDetail} {
		if !strings.Contains(cfgLine, want) {
			t.Errorf("content line missing %q: %s", want, cfgLine)
		}
	}

	scope := rec.lines[13]
	for _, clause := range []string{"individual pull was routed through the verifier", "fallback condition a future containerd release may add",
		"ctr images pull --local", "ctr content fetch", "ctr images tag", "boot ctr images import", "never re-pulled",
		"(5) whether containerd has the bindir image-verifier plugin loaded at all",
		// Clause (6) is what keeps the content line from reading as assurance.
		"(6) whether the daemon parsed the bytes now on disk, which no file comparison can show",
		"(7) whether the reference copy itself is the one this image shipped"} {
		if !strings.Contains(scope, clause) {
			t.Errorf("scope line missing %q", clause)
		}
	}
	last := rec.lines[14]
	if !strings.HasPrefix(last, "verifier-report: summary facts=12 ok=12 unexpected=0 unobserved=0 dump=ok deprecations=ok note=") {
		t.Errorf("summary = %s", last)
	}

	in.Dump.Stdout = dumpText(criDefaults(), LegacyBinDir)
	rec = render(Evaluate(in))
	if rec.levels[0] != LevelError || rec.levels[len(rec.levels)-1] != LevelError {
		t.Errorf("unexpected must log at Error: %v", rec.levels)
	}
	in = goodInputs()
	in.Freshness.ConfigMtime = Stamp{999, true}
	rec = render(Evaluate(in))
	if rec.levels[0] != LevelWarn || rec.levels[len(rec.levels)-1] != LevelWarn {
		t.Errorf("unobserved must log at Warn: %v", rec.levels)
	}
}

// contentVariant is one content reading and the provenance it must produce.
type contentVariant struct {
	name string
	want ConfigProvenance
	cc   ConfigContent
}

// contentVariants returns every content state an attacker can select, not one
// per value: the defect R-20-A3-1 survived review because the old map modeled
// unavailable ONLY as a missing reference, so no sweep ever rendered the text
// an attacker reaches by deleting or swapping the INSTALLED file. Every value
// must appear at least once (TestContentVariantsCoverEveryValue).
func contentVariants() []contentVariant {
	reg := func(size int64, sum string) FileContent {
		return FileContent{State: PathPresent, Kind: KindRegular, Size: size, SHA256: sum, Failure: FailureNone}
	}
	// lstatOnly is a regular file that was Lstat'ed and never opened.
	lstatOnly := func(size int64) FileContent {
		return FileContent{State: PathPresent, Kind: KindRegular, Size: size}
	}
	other := "9f8e7d6c5b4a39281706f5e4d3c2b1a09182736455647382910abcdefabcdef0"
	return []contentVariant{
		{"identical", ProvenanceImageBaked, ConfigContent{Installed: reg(10, goodDigest), Reference: reg(10, goodDigest)}},
		{"same size different bytes", ProvenanceDiffers, ConfigContent{Installed: reg(10, goodDigest), Reference: reg(10, other)}},
		{"different size", ProvenanceDiffers, ConfigContent{Installed: reg(11, ""), Reference: reg(10, "")}},
		{"installed is a fifo", ProvenanceInstalledNotRegular, ConfigContent{
			Installed: FileContent{State: PathPresent, Kind: KindOther},
			Reference: reg(10, goodDigest),
		}},
		{"installed deleted", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathAbsent},
			Reference: reg(10, goodDigest),
		}},
		{"installed lstat refused", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathUnobservable},
			Reference: reg(10, goodDigest),
		}},
		{"installed deleted and reference missing", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathAbsent},
			Reference: FileContent{State: PathAbsent},
		}},
		{"installed swapped after lstat", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureOther},
			Reference: reg(10, goodDigest),
		}},
		{"installed over the read cap", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureOutputCap},
			Reference: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureOutputCap},
		}},
		// A missing or non-regular reference short-circuits collectConfigContent
		// after the Lstats, so the installed side is never hashed: no digest, and
		// Failure still at its zero value. Modeling it with a digest would make
		// "unavailable means the installed file was read" look true under test,
		// which is the false claim R-20-A3-5 removed.
		{"reference missing", ProvenanceUnavailable, ConfigContent{
			Installed: lstatOnly(10),
			Reference: FileContent{State: PathAbsent},
		}},
		{"reference is a fifo", ProvenanceUnavailable, ConfigContent{
			Installed: lstatOnly(10),
			Reference: FileContent{State: PathPresent, Kind: KindOther},
		}},
		{"reference swapped after lstat", ProvenanceUnavailable, ConfigContent{
			Installed: reg(10, goodDigest),
			Reference: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureOther},
		}},
		// R-20-A3-7: an empty digest is "not read", never "no content", whatever
		// Failure says. hashRegularFile cannot produce an empty digest with
		// FailureNone today, so these states are latent -- but the first one is
		// what a future early return in collectConfigContent would produce, and
		// without the SHA256 == "" checks in provenance() two never-opened files
		// would compare equal and render image-baked at info: a forged match.
		// Mutation-proved: dropping those checks used to pass the whole suite.
		{"neither hashed, failure none", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureNone},
			Reference: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureNone},
		}},
		{"neither hashed, failure not run", ProvenanceInstalledUnreadable, ConfigContent{
			Installed: lstatOnly(10),
			Reference: lstatOnly(10),
		}},
		{"reference not hashed, failure none", ProvenanceUnavailable, ConfigContent{
			Installed: reg(10, goodDigest),
			Reference: FileContent{State: PathPresent, Kind: KindRegular, Size: 10, Failure: FailureNone},
		}},
	}
}

// contentVariantFor returns the first variant producing p.
func contentVariantFor(t *testing.T, p ConfigProvenance) ConfigContent {
	t.Helper()
	for _, v := range contentVariants() {
		if v.want == p {
			return v.cc
		}
	}
	t.Fatalf("no content variant produces %q", p)
	return ConfigContent{}
}

// allProvenances is the closed vocabulary, spelled out so that adding a value
// without a variant, a level, and a detail fails a test rather than a review.
var allProvenances = []ConfigProvenance{
	ProvenanceImageBaked, ProvenanceDiffers, ProvenanceInstalledNotRegular,
	ProvenanceInstalledUnreadable, ProvenanceUnavailable,
}

func TestContentVariantsCoverEveryValue(t *testing.T) {
	seen := map[ConfigProvenance]bool{}
	for _, v := range contentVariants() {
		if got, _ := provenance(v.cc); got != v.want {
			t.Errorf("%s: provenance = %q, want %q", v.name, got, v.want)
		}
		seen[v.want] = true
	}
	for _, p := range allProvenances {
		if !seen[p] {
			t.Errorf("no content variant produces %q", p)
		}
	}
}

// installedSideFault says, independently of provenance(), whether the
// installed side failed on its own account. It is deliberately NOT derived from
// the variant's expected value, which would make the check circular. A
// never-opened installed file is a fault only when nothing on the reference
// side explains why it was not opened: a missing reference or a size mismatch
// short-circuits the read, and that is not the installed file's failure.
func installedSideFault(c ConfigContent) bool {
	in, ref := c.Installed, c.Reference
	if in.State != PathPresent || in.Kind != KindRegular {
		return true
	}
	if in.Failure != FailureNone && in.Failure != FailureNotRun {
		return true
	}
	shouldHaveBeenHashed := ref.State == PathPresent && ref.Kind == KindRegular && ref.Size == in.Size
	return shouldHaveBeenHashed && in.SHA256 == ""
}

// TestContentLineNeverExoneratesTheInstalledFile is R-20-A3-1 as a test. Every
// installed-side state must log at ERROR, and no line it can select may tell
// the operator the installed file is not implicated. The banned phrasings are
// the ones the shipped defect used.
func TestContentLineNeverExoneratesTheInstalledFile(t *testing.T) {
	banned := []string{
		"not an observation about the installed file",
		"limit of this instrument",
		"not evidence",
		"NOT evidence",
	}
	for _, v := range contentVariants() {
		in := goodInputs()
		in.ConfigContent = v.cc
		rep := Evaluate(in)
		if installedSideFault(v.cc) {
			if rep.Config.Provenance.Level() != LevelError {
				t.Errorf("%s: an installed-side failure logs at %d, want error", v.name, rep.Config.Provenance.Level())
			}
		}
		for _, l := range render(rep).lines {
			for _, b := range banned {
				if strings.Contains(l, b) {
					t.Errorf("%s: line exonerates (%q): %s", v.name, b, l)
				}
			}
		}
	}
}

// TestContentObservationNeverChangesAFinding is the F-1 constraint as a test.
// The narrowed configGate signature already makes the gate structurally unable
// to see ConfigContent, but the rule is broader than the gate: the content
// reading may not change ANY finding's result or text, and may not contribute a
// summary token. "The bytes match, therefore the dump describes the daemon" is
// a false inference -- restore the canonical file without restarting containerd
// and the bytes match while the daemon still runs the config it loaded at
// start.
func TestContentObservationNeverChangesAFinding(t *testing.T) {
	base := goodInputs()
	base.ConfigContent = ConfigContent{}
	want := Evaluate(base)

	for _, v := range contentVariants() {
		t.Run(v.name, func(t *testing.T) {
			in := goodInputs()
			in.ConfigContent = v.cc
			got := Evaluate(in)

			if got.Config.Provenance != v.want {
				t.Fatalf("provenance = %q, want %q (test variant is wrong)", got.Config.Provenance, v.want)
			}
			if got.Summary != want.Summary {
				t.Errorf("content changed the summary:\n got %+v\nwant %+v", got.Summary, want.Summary)
			}
			if len(got.Findings) != len(want.Findings) {
				t.Fatalf("content changed the number of findings: %d vs %d", len(got.Findings), len(want.Findings))
			}
			for i := range got.Findings {
				if got.Findings[i] != want.Findings[i] {
					t.Errorf("content changed finding %s:\n got %+v\nwant %+v",
						got.Findings[i].Check, got.Findings[i], want.Findings[i])
				}
			}
		})
	}
}

// TestContentObservationCannotOpenTheGate pins the specific inference that the
// counterexample forbids: with the gate CLOSED, a byte-identical config must
// leave all nine config-file facts unobserved.
func TestContentObservationCannotOpenTheGate(t *testing.T) {
	in := goodInputs()
	// Close the gate: config mtime at or after the daemon's start.
	in.Freshness.ConfigMtime = Stamp{999, true}
	in.Freshness.Now = Stamp{2000, true}
	in.ConfigContent = contentVariantFor(t, ProvenanceImageBaked)

	rep := Evaluate(in)
	if rep.Config.Provenance != ProvenanceImageBaked {
		t.Fatalf("provenance = %q, want image-baked", rep.Config.Provenance)
	}
	for _, cf := range ConfigFacts() {
		if f := find(rep, cf.Check); f.Result != ResultUnobserved {
			t.Errorf("%s = %s: a content match must never license a config-file fact", cf.Check, f.Result)
		}
	}
	if rep.Summary.OK != 3 {
		t.Errorf("summary ok = %d, want 3 (the three non-config-file facts)", rep.Summary.OK)
	}
}

// TestContentDetailsSurviveTheValueCapAndRendering is the cap guard for the
// content line. The four details are fixed constants and must reach the journal
// whole -- the defect this package already shipped once was a detail cut off
// mid-clause by that cap.
func TestContentDetailsSurviveTheValueCapAndRendering(t *testing.T) {
	for _, d := range []string{imageBakedDetail, differsDetail, installedNotRegularDetail,
		installedUnreadableDetail, unavailableDetail} {
		if safeValue(d) != d {
			t.Errorf("detail is %d bytes and the cap is %d, so it is cut off: %q", len(d), maxValueBytes, d)
		}
	}
	for _, v := range contentVariants() {
		p := v.name
		in := goodInputs()
		in.ConfigContent = v.cc
		rep := Evaluate(in)
		var line string
		for _, l := range render(rep).lines {
			if strings.HasPrefix(l, "verifier-report: config=") {
				line = l
			}
		}
		if line == "" {
			t.Fatalf("%s: no content line rendered", p)
		}
		if !strings.Contains(line, rep.Config.Detail) {
			t.Errorf("%s: detail does not survive rendering\n  want: %q\n  line: %s", p, rep.Config.Detail, line)
		}
	}
}

// TestContentLineLevels pins the maintainer's decision on severity, including
// the one that is NOT a judgement call: an unhashable installed file logs at
// error, because otherwise making the file unhashable would be the cheapest way
// to quiet this line.
func TestContentLineLevels(t *testing.T) {
	for p, want := range map[ConfigProvenance]Level{
		ProvenanceImageBaked:          LevelInfo,
		ProvenanceDiffers:             LevelInfo,
		ProvenanceInstalledNotRegular: LevelError,
		ProvenanceInstalledUnreadable: LevelError,
		ProvenanceUnavailable:         LevelWarn,
		// The zero value must never read as a match.
		ConfigProvenance(""): LevelWarn,
	} {
		if got := p.Level(); got != want {
			t.Errorf("%q level = %d, want %d", p, got, want)
		}
	}
	if provenanceOrUnavailable("") != ProvenanceUnavailable {
		t.Error("the zero provenance must render as unavailable, not as an empty field")
	}
	// An unevaluated Report must not print an empty provenance.
	var line string
	for _, l := range render(Report{}).lines {
		if strings.HasPrefix(l, "verifier-report: config=") {
			line = l
		}
	}
	if !strings.Contains(line, "config=unavailable") {
		t.Errorf("a zero Report rendered %q", line)
	}
}

func TestScopeLineIsEmittedEvenWhenEveryInstrumentFailed(t *testing.T) {
	rec := render(Evaluate(Inputs{}))
	if !strings.Contains(rec.lines[len(rec.lines)-2], "not-observed=") {
		t.Fatalf("scope line missing: %v", rec.lines)
	}
}

func TestValuesAreCappedAndSanitized(t *testing.T) {
	long := strings.Repeat("x", 5000)
	rep := Report{Findings: []Finding{{
		Check: CheckBinDir, Result: ResultUnexpected, Source: SourceConfigFile,
		Observed: long, Want: "abcdef.0123456789abcdef", Detail: "k " + strings.Repeat("a", 64),
	}}}
	rec := render(rep)
	l := rec.lines[0]
	if len(l) > 1200 {
		t.Errorf("line too long: %d", len(l))
	}
	if strings.Contains(l, "abcdef.0123456789abcdef") {
		t.Error("token-shaped value not sanitized")
	}
	if strings.Contains(l, strings.Repeat("a", 64)) {
		t.Error("hex-shaped value not sanitized")
	}
}

func TestSecretBoundaryRequestedScalarEchoedOthersNot(t *testing.T) {
	const secret = "s3cr3t-PLANTED-VALUE"
	// Half one: a secret that IS the scalar of a requested key in its expected
	// table is echoed (sanitized and capped), because that value is the report.
	in := goodInputs()
	in.Dump.Stdout = dumpText(criDefaults(), secret)
	rec := render(Evaluate(in))
	want := fmt.Sprintf("observed=%q", safeValue(secret))
	found := false
	for _, l := range rec.lines {
		if strings.Contains(l, "check=bin_dir ") && strings.Contains(l, want) {
			found = true
		}
	}
	if !found {
		t.Errorf("the requested scalar must be echoed as %s: %v", want, rec.lines)
	}
	// The cap applies to what is echoed.
	in.Dump.Stdout = dumpText(criDefaults(), strings.Repeat("y", 5000))
	for _, l := range render(Evaluate(in)).lines {
		if len(l) > 1500 {
			t.Errorf("echoed value not capped: %d bytes", len(l))
		}
	}
	// Half two: the same secret in registry.auths and in an unrelated table
	// that even repeats a requested key name is never echoed.
	in = goodInputs()
	in.Dump.Stdout = goodDump() +
		"\n[plugins.'io.containerd.other']\n  bin_dir = '" + secret + "'\n  use_local_image_pull = '" + secret + "'\n" +
		"\n[plugins.'io.containerd.cri.v1.images'.registry.auths.'r']\n  password = '" + secret + "'\n"
	for _, l := range render(Evaluate(in)).lines {
		if strings.Contains(l, secret) {
			t.Errorf("secret from a non-requested table reached a line: %s", l)
		}
	}
}

func TestEvaluateZeroInputsHasNoOKFinding(t *testing.T) {
	rep := Evaluate(Inputs{})
	for _, f := range rep.Findings {
		if f.Result == ResultOK {
			t.Errorf("Evaluate(Inputs{}) rendered ok for %s: %+v", f.Check, f)
		}
	}
	if rep.Summary.OK != 0 {
		t.Errorf("summary ok = %d, want 0", rep.Summary.OK)
	}
}

func TestEveryFixedDetailSurvivesTheValueCap(t *testing.T) {
	var all []Inputs
	for _, m := range evalMutations() {
		in := goodInputs()
		m.mutate(&in)
		all = append(all, in)
	}
	// The gate branches, which evalMutations structurally cannot cover.
	for _, gm := range gateFreshnessMutations() {
		in := goodInputs()
		gm.mutate(&in.Freshness)
		all = append(all, in)
	}
	all = append(all, goodInputs(), Inputs{})
	for _, f := range []Failure{FailureAbsent, FailureExit, FailureTimeout, FailureOutputCap, FailureOther} {
		in := goodInputs()
		in.Dump, in.Deprecations = ExecOutput{Failure: f}, ExecOutput{Failure: f}
		all = append(all, in)
	}
	for i, in := range all {
		for _, f := range Evaluate(in).Findings {
			if safeValue(f.Detail) != f.Detail {
				t.Errorf("input %d: %s detail altered by safeValue (len %d): %q", i, f.Check, len(f.Detail), f.Detail)
			}
		}
	}
}
