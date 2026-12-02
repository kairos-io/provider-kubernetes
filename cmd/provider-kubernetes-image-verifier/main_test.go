package main

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kairos-io/provider-kubernetes/internal/imagelock"
	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
)

const (
	pauseRef   = "registry.k8s.io/pause:3.10.2"
	pauseIndex = "sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4"
	otherSHA   = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

func bundledPins() []imagelock.Pin {
	return []imagelock.Pin{{Ref: pauseRef, Digest: pauseIndex, Verified: true}}
}

// recorder captures what the verifier would have told the node, and whether it
// consulted the lock at all.
type recorder struct {
	notes   []string
	loads   int
	settled int
	// order records settle/notify interleaving so F2's ordering requirement
	// can be asserted rather than assumed.
	order []string
}

func (r *recorder) notify(msg string) {
	r.notes = append(r.notes, msg)
	r.order = append(r.order, "notify")
}

func (r *recorder) settle() {
	r.settled++
	r.order = append(r.order, "settle")
}

func (r *recorder) loader(pins []imagelock.Pin, err error) func() ([]imagelock.Pin, error) {
	return func() ([]imagelock.Pin, error) {
		r.loads++
		return pins, err
	}
}

func argv(name, digest string) []string {
	return []string{"-name", name, "-digest", digest,
		"-stdin-media-type", "application/vnd.oci.descriptor.v1+json"}
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		pins       []imagelock.Pin
		loadErr    error
		wantCode   int
		wantStdout string
		wantNotes  int
		wantLoads  int
	}{
		{
			name: "a pinned reference offered its attested digest is allowed, silently",
			args: argv(pauseRef, pauseIndex), pins: bundledPins(),
			wantCode: exitAllow, wantNotes: 0, wantLoads: 1,
		},
		{
			name: "a pinned reference offered a different digest is refused, with the reason on stdout",
			args: argv(pauseRef, otherSHA), pins: bundledPins(),
			wantCode: exitBlock, wantStdout: "REFUSED", wantNotes: 1, wantLoads: 1,
		},
		{
			name: "an unlisted workload reference is allowed",
			args: argv("docker.io/library/nginx:1.27", pauseIndex), pins: bundledPins(),
			wantCode: exitAllow, wantNotes: 0, wantLoads: 1,
		},
		{
			name: "an unpinnable (digest-only) reference never even reads the lock",
			args: argv("registry.k8s.io/pause@"+pauseIndex, pauseIndex), pins: bundledPins(),
			wantCode: exitAllow, wantNotes: 0, wantLoads: 0,
		},
		{
			name: "unreadable argv allows the pull and says so",
			args: []string{"-name", pauseRef}, pins: bundledPins(),
			wantCode: exitAllow, wantNotes: 1, wantLoads: 0,
		},
		{
			name: "a node that bundled nothing allows the pull SILENTLY",
			args: argv(pauseRef, otherSHA), loadErr: imagelock.ErrNotBundled,
			wantCode: exitAllow, wantNotes: 0, wantLoads: 1,
		},
		{
			name: "an unreadable or unsafe lock allows the pull and reports a fault",
			args: argv(pauseRef, otherSHA), loadErr: errors.New("lock-invalid: trailing bytes"),
			wantCode: exitAllow, wantNotes: 1, wantLoads: 1,
		},
		{
			name: "a lock that pins one reference twice is unusable, so the pull is allowed",
			args: argv(pauseRef, otherSHA),
			pins: []imagelock.Pin{
				{Ref: pauseRef, Digest: pauseIndex, Verified: true},
				{Ref: pauseRef, Digest: otherSHA, Verified: true},
			},
			wantCode: exitAllow, wantNotes: 1, wantLoads: 1,
		},
		{
			name:     "an entry pinning no digest cannot be enforced, so the pull is allowed",
			args:     argv(pauseRef, pauseIndex),
			pins:     []imagelock.Pin{{Ref: pauseRef, Verified: true}},
			wantCode: exitAllow, wantNotes: 1, wantLoads: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{}
			var out bytes.Buffer
			code := run(tc.args, &out, rec.loader(tc.pins, tc.loadErr), rec.notify, rec.settle)
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (notes %v, stdout %q)", code, tc.wantCode, rec.notes, out.String())
			}
			if tc.wantStdout == "" && out.Len() != 0 {
				t.Errorf("want nothing on stdout, got %q", out.String())
			}
			if tc.wantStdout != "" && !strings.Contains(out.String(), tc.wantStdout) {
				t.Errorf("stdout %q does not contain %q", out.String(), tc.wantStdout)
			}
			if len(rec.notes) != tc.wantNotes {
				t.Errorf("notified %d time(s) %v, want %d", len(rec.notes), rec.notes, tc.wantNotes)
			}
			if rec.loads != tc.wantLoads {
				t.Errorf("read the lock %d time(s), want %d", rec.loads, tc.wantLoads)
			}
		})
	}
}

// TestRefusalReasonGoesToStdoutOnly pins the measured containerd contract:
// containerd takes the refusal reason from stdout and discards stderr, so a
// refusal with an empty stdout is a blocked pull with no explanation.
func TestRefusalReasonGoesToStdoutOnly(t *testing.T) {
	rec := &recorder{}
	var out bytes.Buffer
	if code := run(argv(pauseRef, otherSHA), &out, rec.loader(bundledPins(), nil), rec.notify, rec.settle); code != exitBlock {
		t.Fatalf("exit = %d, want %d", code, exitBlock)
	}
	got := out.String()
	switch {
	case got == "":
		t.Fatal("refused the pull with no reason on stdout: the operator would see an unexplained failure")
	case strings.ContainsAny(got, "\n\r"):
		t.Errorf("the reason must be a single line, got %q", got)
	case !strings.Contains(got, pauseRef), !strings.Contains(got, pauseIndex), !strings.Contains(got, otherSHA):
		t.Errorf("the reason must name the reference, the pinned digest and the offered one: %q", got)
	}
}

// TestGuardTurnsAPanicIntoAnAllow is the guard that makes "every failure we can
// detect ends in exit 0" true even when this program is buggy: a panic exits 2,
// and containerd reads any non-zero exit as a refusal, so an unguarded crash
// would block every image pull on the node.
func TestGuardTurnsAPanicIntoAnAllow(t *testing.T) {
	rec := &recorder{}
	code := guard(rec.notify, func() int { panic("a bug in the decision path") })
	if code != exitAllow {
		t.Errorf("exit = %d, want %d: a panic must allow the pull", code, exitAllow)
	}
	if len(rec.notes) != 1 || !strings.Contains(rec.notes[0], "panicked") {
		t.Errorf("a panic must be reported on the verifier's own channel, got %v", rec.notes)
	}
}

func TestGuardPassesThroughAnOrdinaryVerdict(t *testing.T) {
	rec := &recorder{}
	if code := guard(rec.notify, func() int { return exitBlock }); code != exitBlock {
		t.Errorf("exit = %d, want %d", code, exitBlock)
	}
	if len(rec.notes) != 0 {
		t.Errorf("no panic means no note, got %v", rec.notes)
	}
}

// TestNotifyNeverPanicsWithoutASocket covers the normal unit-test environment,
// where /dev/log may not exist: telemetry must stay harmless.
func TestNotifyNeverPanicsWithoutASocket(t *testing.T) {
	notify("a message with a \n newline and \x00 control bytes")
}

// TestARefusalDisarmsTheWatchdogBeforeEmitting is F2, the one defect found in
// review that could move the verdict in the dangerous direction. The watchdog
// exists to allow the pull if we are too slow, but once a refusal is DECIDED it
// must not be able to fire: a slow lock read followed by the block path's
// bounded syslog write could otherwise let the watchdog's exit(0) land after
// the verdict, silently converting a refusal into an allow.
func TestARefusalDisarmsTheWatchdogBeforeEmitting(t *testing.T) {
	rec := &recorder{}
	var out bytes.Buffer
	if code := run(argv(pauseRef, otherSHA), &out, rec.loader(bundledPins(), nil), rec.notify, rec.settle); code != exitBlock {
		t.Fatalf("exit = %d, want %d", code, exitBlock)
	}
	if rec.settled != 1 {
		t.Fatalf("the watchdog was disarmed %d time(s), want exactly 1", rec.settled)
	}
	if len(rec.order) == 0 || rec.order[0] != "settle" {
		t.Errorf("the watchdog must be disarmed BEFORE anything slow runs, got order %v", rec.order)
	}
}

// TestAnAllowDoesNotNeedToDisarmTheWatchdog documents the asymmetry: on the
// allow path the watchdog firing would reach the same verdict, so disarming is
// unnecessary and deliberately not done.
func TestAnAllowDoesNotNeedToDisarmTheWatchdog(t *testing.T) {
	rec := &recorder{}
	var out bytes.Buffer
	if code := run(argv(pauseRef, pauseIndex), &out, rec.loader(bundledPins(), nil), rec.notify, rec.settle); code != exitAllow {
		t.Fatalf("exit = %d, want %d", code, exitAllow)
	}
	if rec.settled != 0 {
		t.Errorf("the allow path need not disarm the watchdog, got %d call(s)", rec.settled)
	}
}

// TestNoPinCarriesTheAttestingIdentity is security review condition (A): the
// guarantee that a cosign identity can never reach a pod event rests on these
// structs simply not having those fields. A comment cannot fail CI, so this
// pins the exact field sets -- adding Identity or Issuer (or anything else)
// must force a review rather than silently widening what a refusal can print.
func TestNoPinCarriesTheAttestingIdentity(t *testing.T) {
	for _, tc := range []struct {
		what reflect.Type
		want []string
	}{
		{reflect.TypeOf(imagelock.Pin{}), []string{"Ref", "Digest", "ManifestDigest", "Verified", "VerifyReason"}},
		{reflect.TypeOf(imageverifier.Entry{}), []string{"Ref", "Digest", "ManifestDigest", "Verified", "VerifyReason"}},
		{reflect.TypeOf(imageverifier.Pin{}), []string{"Digest", "ManifestDigest", "Verified", "VerifyReason"}},
	} {
		t.Run(tc.what.String(), func(t *testing.T) {
			var got []string
			for i := range tc.what.NumField() {
				got = append(got, tc.what.Field(i).Name)
			}
			// imagelock.ParseLock's document is exported, so VerifiedBy's cosign
			// identity and issuer are reachable by a careless caller; none of
			// these types may carry them, whatever the exact field set is.
			for _, name := range got {
				for _, banned := range []string{"Identity", "Issuer", "VerifiedBy"} {
					if strings.Contains(name, banned) {
						t.Errorf("field %q carries attesting-identity content (%s); verifier messages surface in pod events", name, banned)
					}
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("fields = %v, want exactly %v; a new field here widens what a refusal message and the journal can carry, so it needs a security review",
					got, tc.want)
			}
		})
	}
}
