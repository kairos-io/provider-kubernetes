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
		"(5) whether containerd has the bindir image-verifier plugin loaded at all"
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

// Log writes one fixed line per fact, then the not-observed scope line, then
// the summary line last. The line shapes are constants.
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
	logf(LevelInfo, scopeFormat, ScopeNote)
	s := r.Summary
	logf(s.Level(), summaryFormat, s.Facts, s.OK, s.Unexpected, s.Unobserved, s.Dump, s.Deprecations, SummaryNote)
}
