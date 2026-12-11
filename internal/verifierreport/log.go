package verifierreport

import (
	"unicode/utf8"

	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

// Logf is the sink Log writes to. Tests pass a recorder; production adapts
// logrus.
type Logf func(level Level, format string, args ...any)

const (
	// maxValueBytes caps every value that reaches a line.
	maxValueBytes = 256

	findingFormat = "verifier-report: check=%s result=%s source=%s observed=%q want=%q detail=%q"
	summaryFormat = "verifier-report: summary facts=%d ok=%d unexpected=%d unobserved=%d dump=%s deprecations=%s note=%q"
	scopeFormat   = "verifier-report: not-observed=%q"
	// configFormat carries the content observation. Note it has no result= and
	// no check=: it is deliberately not shaped like a fact, so a grep for the
	// facts does not pick it up and it cannot be mistaken for one of them.
	configFormat = "verifier-report: config=%s installed=%q reference=%q installed-sha256=%s reference-sha256=%s detail=%q"

	// SummaryNote is the fixed note on the summary line.
	SummaryNote = "observed facts only, not a verdict on whether the pull-time pin is applied to any pull; " +
		"the config-file facts describe " + ConfigPath + " as resolved now, which the running daemon may predate"

	// ScopeNote names, as distinct clauses, what this report cannot see. It is
	// always emitted and must not be shortened to a docs link: it is the one
	// place where what the report cannot see sits next to what it did see.
	ScopeNote = "this report does not observe: (1) whether any individual pull was routed through the verifier; " +
		"(2) any fallback condition a future containerd release may add; " +
		"(3) pulls that are not CRI or transfer-service pulls (ctr images pull --local, ctr content fetch, ctr images tag, the boot ctr images import); " +
		"(4) images already in the local store, which are never re-pulled; " +
		"(5) whether containerd has the bindir image-verifier plugin loaded at all; " +
		// Clause (6) is what structurally stops the content line being read as
		// an ok-maker. It sits in the scope note, which is always emitted, so
		// the limit travels next to the observation on every single run.
		"(6) whether the daemon parsed the bytes now on disk, which no file comparison can show; " +
		// Clause (7) bounds image-baked from the other side: the comparison is
		// between two paths, and nothing here observes that the reference copy
		// is the one the image shipped. Anyone who can write both gets a match.
		"(7) whether the reference copy itself is the one this image shipped"
)

// The five fixed details of the content observation, one per ConfigProvenance.
// They are constants, not composed text: the number of distinct sentences a
// root-controllable input can select IS the attack surface of this channel, and
// both of this gate's prior text defects came from a branchy detail that named
// causes. None of these names a cause, and none tells the operator what not to
// suspect.
const (
	imageBakedDetail = "the installed file is byte-identical to the reference copy at the path above, as " +
		"both were read during this run; this does not show which bytes the running daemon parsed"
	differsDetail = "the installed file is not byte-identical to the reference copy at the path above; " +
		"a deliberate local customization and an edit made during this boot both produce this; " +
		"diff the two paths above to see what differs"
	installedNotRegularDetail = "the installed config path is not a regular file, so it has no contents to " +
		"compare; containerd may still have parsed something through that path"
	installedUnreadableDetail = "the installed config path could not be read as a regular file during this " +
		"run, so no comparison was made and nothing is known about its contents"
	unavailableDetail = "the reference copy at the path above could not be read, so no comparison was made; " +
		"this line says nothing about the installed file's contents either way"
)

// safeValue prepares a value for a line. Values here are operator-controlled
// (a bin_dir, a file mode); kubeadm.Sanitize strips secret-shaped substrings
// and the cap bounds the line. This is the deliberate contrast with ADR-20's
// decision NOT to sanitize the verifier's refusal message, where Sanitize would
// have eaten the digests that were the substance; this report carries none.
// The %q in the format string escapes anything non-printable.
func safeValue(s string) string {
	s = kubeadm.Sanitize(s)
	if len(s) <= maxValueBytes {
		return s
	}
	s = s[:maxValueBytes]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}

// digestOrDash renders an unread digest as "-" rather than as an empty field,
// so "not read" cannot be misread as "no content".
func digestOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// provenanceOrUnavailable maps the zero value onto unavailable, so a Report
// that was never evaluated cannot print an empty provenance that a reader might
// take for a match.
func provenanceOrUnavailable(p ConfigProvenance) ConfigProvenance {
	if p == "" {
		return ProvenanceUnavailable
	}
	return p
}

// Log writes one fixed line per fact, then the content line, then the
// not-observed scope line, then the summary line last. The line shapes are
// constants.
func Log(r Report, logf Logf) {
	if logf == nil {
		return
	}
	for _, f := range r.Findings {
		detail := safeValue(f.Detail)
		if f.Caveat != "" {
			// Appended after the cap: it is a fixed literal that must survive.
			if detail != "" {
				detail += "; "
			}
			detail += f.Caveat
		}
		logf(f.Level(), findingFormat, f.Check, f.Result, f.Source,
			safeValue(f.Observed), safeValue(f.Want), detail)
	}
	// The content line sits between the facts and the summary: after the facts
	// because it is not one, before the summary because the summary tallies
	// only facts and must stay the last line.
	c := r.Config
	logf(c.Provenance.Level(), configFormat, provenanceOrUnavailable(c.Provenance),
		ConfigPath, ReferenceConfigPath, digestOrDash(c.InstalledSHA256),
		digestOrDash(c.ReferenceSHA256), safeValue(c.Detail))

	logf(LevelInfo, scopeFormat, ScopeNote)
	s := r.Summary
	logf(s.Level(), summaryFormat, s.Facts, s.OK, s.Unexpected, s.Unobserved, s.Dump, s.Deprecations, SummaryNote)
}
