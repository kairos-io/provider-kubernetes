package verifierreport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// withinDeadline runs f and fails the test if it has not returned in time.
// Every content read in this package is wrapped in it, because the hazard these
// tests exist for is not a wrong answer: it is a read that never returns.
// TotalBudget is a context deadline and does nothing for a blocking syscall, so
// a regression here would stall the import unit to TimeoutStartSec=360 -- six
// minutes of boot and then a failed unit, from a self-report that is forbidden
// to be able to fail a boot.
func withinDeadline(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return within 10s: it blocked, which can stall the whole boot", what)
	}
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("cannot create a FIFO here: %v", err)
	}
}

// TestInstalledConfigFifoIsReportedNotOpened is THE regression test for the one
// genuinely new hazard this feature introduces. Before it, nothing in this
// package opened a path an attacker can influence: the only os.Open is
// readCapped (/proc files) and configMtime is Lstat/Stat only.
//
// A FIFO at the installed config path must be REPORTED, never opened. And it
// must render installed-not-regular (error), not unavailable (warn): if an
// unhashable file were only an instrument failure, the cheapest way to lower
// this line's severity would be to make the file unhashable, which is exactly
// the move available to someone who can write /etc but not the image.
func TestInstalledConfigFifoIsReportedNotOpened(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "config.toml")
	reference := filepath.Join(dir, "reference.toml")
	mkfifo(t, installed)
	if err := os.WriteFile(reference, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var got ConfigContent
	withinDeadline(t, "collectConfigContent on a FIFO", func() {
		got = collectConfigContent(context.Background(), installed, reference)
	})

	if got.Installed.State != PathPresent || got.Installed.Kind == KindRegular {
		t.Errorf("installed = %+v, want present and not regular", got.Installed)
	}
	if got.Installed.SHA256 != "" {
		t.Errorf("a FIFO was hashed: %q -- it must not be opened at all", got.Installed.SHA256)
	}
	p, _ := provenance(got)
	if p != ProvenanceInstalledNotRegular {
		t.Errorf("provenance = %q, want %q: an unhashable installed file must not be able to "+
			"downgrade this line to a warning", p, ProvenanceInstalledNotRegular)
	}
}

// TestHashRegularFileCannotBlockOnAFifo attacks the hardened read DIRECTLY,
// bypassing the Lstat guard that collectConfigContent puts in front of it. The
// guard and the open flags are independent defenses and the window between them
// is real (the path can be swapped after the Lstat), so the open itself must be
// non-blocking and must refuse a non-regular target on the descriptor.
func TestHashRegularFileCannotBlockOnAFifo(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	mkfifo(t, fifo)

	var (
		sum  string
		fail Failure
	)
	withinDeadline(t, "hashRegularFile on a FIFO", func() {
		sum, fail = hashRegularFile(fifo)
	})
	if sum != "" || fail == FailureNone {
		t.Errorf("hashRegularFile(fifo) = (%q, %q), want empty with a failure", sum, fail)
	}
}

// TestHashRegularFileRefusesASymlink pins O_NOFOLLOW: a symlink swapped in
// after the Lstat must be refused, not followed to its target.
func TestHashRegularFileRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	sum, fail := hashRegularFile(link)
	if sum != "" || fail == FailureNone {
		t.Errorf("hashRegularFile(symlink) = (%q, %q), want refused", sum, fail)
	}
}

func TestHashRegularFileRefusesADirectory(t *testing.T) {
	sum, fail := hashRegularFile(t.TempDir())
	if sum != "" || fail == FailureNone {
		t.Errorf("hashRegularFile(dir) = (%q, %q), want refused", sum, fail)
	}
}

func TestHashRegularFileHashesAndBounds(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	body := []byte("bin_dir = \"/usr/lib\"\n")
	if err := os.WriteFile(good, body, 0o644); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(body)
	sum, fail := hashRegularFile(good)
	if fail != FailureNone || sum != hex.EncodeToString(want[:]) {
		t.Errorf("hashRegularFile(good) = (%q, %q), want %q none", sum, fail, hex.EncodeToString(want[:]))
	}

	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", maxConfigBytes+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if sum, fail := hashRegularFile(big); sum != "" || fail != FailureOutputCap {
		t.Errorf("hashRegularFile(over cap) = (%q, %q), want empty output-over-cap", sum, fail)
	}
}

// TestSizeMismatchIsDiffersWithoutReading closes the "append megabytes to blow
// the read cap" evasion: unequal sizes already prove non-identity, so the
// comparison must reach differs WITHOUT opening either file, rather than
// failing the read and reporting the quieter unavailable.
func TestSizeMismatchIsDiffersWithoutReading(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "config.toml")
	reference := filepath.Join(dir, "reference.toml")
	if err := os.WriteFile(installed, []byte(strings.Repeat("a", maxConfigBytes+4096)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reference, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var got ConfigContent
	withinDeadline(t, "collectConfigContent on a huge installed file", func() {
		got = collectConfigContent(context.Background(), installed, reference)
	})
	if got.Installed.SHA256 != "" || got.Reference.SHA256 != "" {
		t.Error("sizes already differ, so neither file should have been opened")
	}
	if p, _ := provenance(got); p != ProvenanceDiffers {
		t.Errorf("provenance = %q, want %q: an oversized installed file must not be able to "+
			"turn this line into the quieter unavailable", p, ProvenanceDiffers)
	}
}

func TestConfigContentAbsentPaths(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(real, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "nope")

	// A missing REFERENCE is an instrument limit: the record ships in the same
	// image as the reader, so its absence says nothing about the installed file.
	got := collectConfigContent(context.Background(), real, missing)
	if got.Reference.State != PathAbsent {
		t.Errorf("reference state = %q, want %q", got.Reference.State, PathAbsent)
	}
	if p, _ := provenance(got); p != ProvenanceUnavailable {
		t.Errorf("provenance = %q, want %q", p, ProvenanceUnavailable)
	}

	// A missing INSTALLED file is installed-unreadable at ERROR -- neither
	// differs (no content was compared) nor unavailable, whose text says nothing
	// about the installed side. Deleting the file is the cheapest way to close
	// the whole config channel, so it must not be the quietest (R-20-A3-1).
	got = collectConfigContent(context.Background(), missing, real)
	if p, _ := provenance(got); p != ProvenanceInstalledUnreadable {
		t.Errorf("provenance = %q, want %q", p, ProvenanceInstalledUnreadable)
	}
}

func TestConfigContentIdenticalAndDifferingBytes(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	c := filepath.Join(dir, "c")
	if err := os.WriteFile(a, []byte("bin_dir = \"/usr/lib\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("bin_dir = \"/usr/lib\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Same length, different bytes: the size pre-check cannot separate these,
	// so this is the case that proves the digests are actually compared.
	if err := os.WriteFile(c, []byte("bin_dir = \"/usr/bin\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if p, _ := provenance(collectConfigContent(context.Background(), a, b)); p != ProvenanceImageBaked {
		t.Errorf("identical files = %q, want %q", p, ProvenanceImageBaked)
	}
	got := collectConfigContent(context.Background(), a, c)
	if got.Installed.Size != got.Reference.Size {
		t.Fatal("test setup: these files must be the same size")
	}
	if p, _ := provenance(got); p != ProvenanceDiffers {
		t.Errorf("same-size different bytes = %q, want %q", p, ProvenanceDiffers)
	}
}

// TestDockerfileSizeGuardMatchesTheReadCap keeps the build-time size guard
// (R-20-A3-6) and maxConfigBytes equal. If they drift, either the build admits
// a config the report cannot read -- a chronic error on every node -- or it
// refuses one the report could read.
func TestDockerfileSizeGuardMatchesTheReadCap(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	m := regexp.MustCompile(`max_config_bytes=([0-9]+);`).FindAllSubmatch(b, -1)
	if len(m) != 1 {
		t.Fatalf("want exactly one max_config_bytes=N; in the Dockerfile, found %d", len(m))
	}
	if got, want := string(m[0][1]), strconv.Itoa(maxConfigBytes); got != want {
		t.Errorf("Dockerfile max_config_bytes=%s, maxConfigBytes=%s: change them together", got, want)
	}
}
