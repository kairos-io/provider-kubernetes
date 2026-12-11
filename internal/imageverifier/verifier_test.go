package imageverifier

import (
	"strings"
	"testing"
)

// Real values from the shipped v1.37.0 lock, so the tests exercise the same
// shapes production sees. pauseIndex is the cosign-verified index digest and
// pauseManifest the linux/amd64 child; etcdIndex belongs to a DIFFERENT
// bundled entry and exists here only to drive the substitution tests.
const (
	pauseRef      = "registry.k8s.io/pause:3.10.2"
	pauseIndex    = "sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4"
	pauseManifest = "sha256:412c4a7219cb8a299a37337f3d87810c5340095322e15594a1637785adad0f17"
	etcdRef       = "registry.k8s.io/etcd:3.7.0-0"
	etcdIndex     = "sha256:6ecefbe2a0d4c0e4c0f1f1f6d6b9e4b0f5a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5"
)

// testPins builds the pin map the way production does. Every fixture sets
// Verified EXPLICITLY: ADR-16-A4 caught a fixture that omitted it, silently
// took the unsigned path, and let a wrong assertion pass.
func testPins(t *testing.T, entries ...Entry) map[string]Pin {
	t.Helper()
	pins, err := Pins(entries)
	if err != nil {
		t.Fatalf("Pins(%v): unexpected error %v", entries, err)
	}
	return pins
}

func bundled() []Entry {
	return []Entry{
		{Ref: pauseRef, Digest: pauseIndex, ManifestDigest: pauseManifest, Verified: true},
		{Ref: etcdRef, Digest: etcdIndex, ManifestDigest: "", Verified: true},
	}
}

// TestPinnedRefAcceptsEitherAttestedDigest covers the deliberate two-value
// pair: containerd handed the INDEX digest in every measurement, but a
// registry or future containerd presenting this platform's child manifest as
// the root descriptor must not make the verifier refuse attested content.
func TestPinnedRefAcceptsEitherAttestedDigest(t *testing.T) {
	pins := testPins(t, bundled()...)
	for name, digest := range map[string]string{
		"index digest (what containerd hands us today)": pauseIndex,
		"this platform's child manifest digest":         pauseManifest,
	} {
		t.Run(name, func(t *testing.T) {
			if v := Decide(pins, pauseRef, digest); v.Block || v.Fault != "" {
				t.Errorf("Decide(%s, %s) = %+v, want a clean allow", pauseRef, digest, v)
			}
		})
	}
}

// TestRefSubstitutionBetweenTwoBundledImagesIsRefused is named for the attack,
// not the function. A membership test over the set of all lock digests would
// accept this: pause's NAME bound to etcd's attested DIGEST. Both values are
// attested, just not for this reference, which is why the lookup must be per
// entry. ADR-16-A4 had to correct exactly this once already.
func TestRefSubstitutionBetweenTwoBundledImagesIsRefused(t *testing.T) {
	pins := testPins(t, bundled()...)
	v := Decide(pins, pauseRef, etcdIndex)
	if !v.Block {
		t.Fatalf("Decide(%s, <etcd's attested digest>) = %+v, want BLOCK: "+
			"a digest attested for another entry must not satisfy this reference", pauseRef, v)
	}
	if !strings.Contains(v.Reason, pauseIndex) || !strings.Contains(v.Reason, etcdIndex) {
		t.Errorf("reason must state both pinned and offered digests, got %q", v.Reason)
	}
}

func TestDecide(t *testing.T) {
	pins := testPins(t, bundled()...)
	unsigned := testPins(t, Entry{
		Ref: pauseRef, Digest: pauseIndex, Verified: false, VerifyReason: "no-upstream-signature",
	})
	noDigest := testPins(t, Entry{Ref: pauseRef, Verified: true})

	for _, tc := range []struct {
		name       string
		pins       map[string]Pin
		ref        string
		digest     string
		wantBlock  bool
		wantFault  bool
		wantInText []string
	}{
		{
			name: "a reference the lock does not pin is allowed, and this is mandatory",
			pins: pins, ref: "docker.io/library/nginx:1.27", digest: pauseIndex,
		},
		{
			name: "a pinned reference offered the wrong digest is refused",
			pins: pins, ref: pauseRef,
			digest:    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			wantBlock: true, wantInText: []string{pauseRef, "REFUSED", "attested"},
		},
		{
			name: "an unsigned entry is still enforced but never called attested",
			pins: unsigned, ref: pauseRef,
			digest:    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			wantBlock: true, wantInText: []string{"UNSIGNED", "no-upstream-signature"},
		},
		{
			name: "a digest-only reference is out of scope and allowed",
			pins: pins, ref: "registry.k8s.io/pause@" + etcdIndex, digest: etcdIndex,
		},
		{
			name: "a variant host spelling is a different, unpinned record",
			pins: pins, ref: "REGISTRY.k8s.io/pause:3.10.2", digest: etcdIndex,
		},
		{
			name: "an explicit-port spelling is likewise unpinned",
			pins: pins, ref: "registry.k8s.io:443/pause:3.10.2", digest: etcdIndex,
		},
		{
			name: "a well-formed digest of another algorithm is refused for a pinned ref",
			pins: pins, ref: pauseRef,
			digest:    "sha512:" + strings.Repeat("a", 128),
			wantBlock: true,
		},
		{
			name: "an unparseable digest is a parsing accident: allow and report",
			pins: pins, ref: pauseRef, digest: "not-a-digest",
			wantFault: true,
		},
		{
			// F3: the registry chooses how the digest is spelled, so anything
			// algorithm-prefixed that is not a pinned value must refuse --
			// otherwise a differently-spelled sha256 is a free bypass.
			name: "sha256 with a malformed payload refuses, it does not fault open",
			pins: pins, ref: pauseRef, digest: "sha256:tooshort",
			wantBlock: true, wantInText: []string{"cannot be compared"},
		},
		{
			name: "UPPERCASE sha256 hex refuses: it read as a bypass oracle before F3",
			pins: pins, ref: pauseRef,
			digest:    "sha256:" + strings.Repeat("A", 64),
			wantBlock: true, wantInText: []string{"cannot be compared"},
		},
		{
			name: "a digest with no algorithm separator at all is the one arm that allows",
			pins: pins, ref: pauseRef, digest: "deadbeef",
			wantFault: true,
		},
		{
			name: "an entry pinning no digest cannot be enforced",
			pins: noDigest, ref: pauseRef, digest: pauseIndex,
			wantFault: true,
		},
		{
			// F4: an empty offered digest must never satisfy an empty pinned
			// field by plain string equality. Unreachable via ParseArgs, but
			// Decide is exported and pure, so it must hold on its own.
			name: "an empty offered digest never matches an empty pinned field",
			pins: testPins(t, Entry{Ref: pauseRef, ManifestDigest: pauseManifest, Verified: true}),
			ref:  pauseRef, digest: "",
			wantFault: true,
		},
		{
			name: "a tag-bearing reference that also carries a digest keeps its tag and is compared",
			pins: pins, ref: pauseRef + "@" + etcdIndex, digest: etcdIndex,
			wantBlock: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := Decide(tc.pins, tc.ref, tc.digest)
			if v.Block != tc.wantBlock {
				t.Errorf("Block = %v, want %v (verdict %+v)", v.Block, tc.wantBlock, v)
			}
			if (v.Fault != "") != tc.wantFault {
				t.Errorf("Fault = %q, want fault present = %v", v.Fault, tc.wantFault)
			}
			if !tc.wantBlock && v.Reason != "" {
				t.Errorf("an allow must carry no stdout reason, got %q", v.Reason)
			}
			for _, want := range tc.wantInText {
				if !strings.Contains(v.Reason, want) {
					t.Errorf("reason %q does not contain %q", v.Reason, want)
				}
			}
		})
	}
}

// TestUnsignedEntryIsNeverDescribedAsAttested is the ADR-16-A4 discipline as
// its own assertion, so the wording cannot regress unnoticed.
func TestUnsignedEntryIsNeverDescribedAsAttested(t *testing.T) {
	pins := testPins(t, Entry{Ref: pauseRef, Digest: pauseIndex, Verified: false, VerifyReason: "cosign-unavailable"})
	v := Decide(pins, pauseRef, "sha256:"+strings.Repeat("b", 64))
	if !v.Block {
		t.Fatalf("want BLOCK, got %+v", v)
	}
	if strings.Contains(v.Reason, "attested") {
		t.Errorf("an unsigned entry must never be described as attested: %q", v.Reason)
	}
	if !strings.Contains(v.Reason, "UNSIGNED") {
		t.Errorf("an unsigned entry must be labeled UNSIGNED: %q", v.Reason)
	}
}

func TestParseArgs(t *testing.T) {
	const d = pauseIndex
	for _, tc := range []struct {
		name                       string
		args                       []string
		wantName, wantDig, wantErr string
	}{
		{
			name: "the argv containerd actually passes",
			args: []string{"-name", pauseRef, "-digest", d,
				"-stdin-media-type", "application/vnd.oci.descriptor.v1+json"},
			wantName: pauseRef, wantDig: d,
		},
		{
			name:     "double-dash and inline forms",
			args:     []string{"--name=" + pauseRef, "--digest=" + d},
			wantName: pauseRef, wantDig: d,
		},
		{
			name:     "mixed forms",
			args:     []string{"-name=" + pauseRef, "--digest", d},
			wantName: pauseRef, wantDig: d,
		},
		{
			name:     "an unknown future flag is ignored, never rejected",
			args:     []string{"-name", pauseRef, "-digest", d, "-brand-new-flag", "x", "positional"},
			wantName: pauseRef, wantDig: d,
		},
		{
			name:     "repeated with identical values is fine",
			args:     []string{"-name", pauseRef, "-name", pauseRef, "-digest", d},
			wantName: pauseRef, wantDig: d,
		},
		{
			name:    "repeated -name with different values cannot be resolved",
			args:    []string{"-name", pauseRef, "-name", etcdRef, "-digest", d},
			wantErr: "repeated",
		},
		{
			name:    "repeated -digest with different values cannot be resolved",
			args:    []string{"-name", pauseRef, "-digest", d, "-digest", etcdIndex},
			wantErr: "repeated",
		},
		{name: "a trailing flag with no value", args: []string{"-name", pauseRef, "-digest"}, wantErr: "no value"},
		{name: "no name", args: []string{"-digest", d}, wantErr: "no usable -name"},
		{name: "no digest", args: []string{"-name", pauseRef}, wantErr: "no usable -digest"},
		{name: "empty argv", args: nil, wantErr: "no usable -name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotName, gotDig, fault := ParseArgs(tc.args)
			if tc.wantErr != "" {
				if !strings.Contains(fault, tc.wantErr) {
					t.Fatalf("fault = %q, want it to mention %q", fault, tc.wantErr)
				}
				if gotName != "" || gotDig != "" {
					t.Errorf("a fault must yield no values, got %q/%q", gotName, gotDig)
				}
				return
			}
			if fault != "" {
				t.Fatalf("unexpected fault %q", fault)
			}
			if gotName != tc.wantName || gotDig != tc.wantDig {
				t.Errorf("= %q/%q, want %q/%q", gotName, gotDig, tc.wantName, tc.wantDig)
			}
		})
	}
}

func TestMatchKey(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{pauseRef, pauseRef},
		{"registry.k8s.io/pause@" + pauseIndex, ""},
		{"host:5000/p@" + pauseIndex, ""},
		{"host:5000/p:v1@" + pauseIndex, "host:5000/p:v1"},
		{"registry.k8s.io/coredns/coredns:v1.14.6", "registry.k8s.io/coredns/coredns:v1.14.6"},
		{"host:5000/path/img:tag", "host:5000/path/img:tag"},
		{"nginx", ""},
		{"", ""},
	} {
		if got := MatchKey(tc.in); got != tc.want {
			t.Errorf("MatchKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestCraftedReferenceCannotInjectALogLine guards the message surface: -name
// is fully caller-controlled and the reason reaches pod events and the
// journal, so a newline would otherwise forge a second record.
func TestCraftedReferenceCannotInjectALogLine(t *testing.T) {
	hostile := pauseRef + "\nNov 30 00:00:00 node containerd[1]: forged line"
	pins := testPins(t, Entry{Ref: hostile, Digest: pauseIndex, Verified: true})
	v := Decide(pins, hostile, "sha256:"+strings.Repeat("c", 64))
	if !v.Block {
		t.Fatalf("want BLOCK, got %+v", v)
	}
	if strings.ContainsAny(v.Reason, "\n\r") {
		t.Errorf("reason must be a single line, got %q", v.Reason)
	}
	if len(v.Reason) > maxReasonBytes {
		t.Errorf("reason is %d bytes, over the %d cap", len(v.Reason), maxReasonBytes)
	}
}

func TestPinsRejectsDuplicateAndEmptyRefs(t *testing.T) {
	if _, err := Pins([]Entry{
		{Ref: pauseRef, Digest: pauseIndex, Verified: true},
		{Ref: pauseRef, Digest: etcdIndex, Verified: true},
	}); err == nil {
		t.Error("a duplicate ref must be an error, not a silent last-wins")
	}
	if _, err := Pins([]Entry{{Ref: "", Digest: pauseIndex, Verified: true}}); err == nil {
		t.Error("an empty ref must be an error")
	}
}

func TestInstalledPathIsImageOwned(t *testing.T) {
	if InstalledPath != BinDir+"/"+BinName {
		t.Errorf("InstalledPath %q is not BinDir/BinName", InstalledPath)
	}
	for _, bad := range []string{"/opt/", "/usr/local/", "/etc/", "/var/"} {
		if strings.HasPrefix(InstalledPath, bad) {
			t.Errorf("%q is under %q, which is not image-owned and read-only", InstalledPath, bad)
		}
	}
	if strings.HasPrefix(BinName, "agent-provider-") {
		t.Errorf("%q collides with kairos-agent's provider-discovery prefix", BinName)
	}
}

// TestRefusalReasonSurvivesTheCap is a regression guard for a defect found by
// running the real binary against the real shipped lock: the cap was smaller
// than a realistic message, so the remedy -- the only actionable part -- was
// silently truncated away, leaving an operator a refusal with no way out.
func TestRefusalReasonSurvivesTheCap(t *testing.T) {
	// The worst realistic case: the longest bundled reference, an entry that
	// pins BOTH digests, and an offered digest, i.e. three 71-byte digests.
	pins := testPins(t, Entry{
		Ref:            "registry.k8s.io/kube-controller-manager:v1.37.0",
		Digest:         pauseIndex,
		ManifestDigest: pauseManifest,
		Verified:       true,
	})
	v := Decide(pins, "registry.k8s.io/kube-controller-manager:v1.37.0", "sha256:"+strings.Repeat("d", 64))
	if !v.Block {
		t.Fatalf("want BLOCK, got %+v", v)
	}
	for _, want := range []string{"Remedy", "R-IMGPROV", pauseIndex, pauseManifest} {
		if !strings.Contains(v.Reason, want) {
			t.Errorf("the reason was truncated before %q (len %d, cap %d): %q",
				want, len(v.Reason), maxReasonBytes, v.Reason)
		}
	}
	if len(v.Reason) > maxReasonBytes {
		t.Errorf("reason is %d bytes, over the %d cap", len(v.Reason), maxReasonBytes)
	}
}

// TestRefusalReasonSurvivesTheCapInTheWorstCase is F5b: the realistic case fit
// comfortably, but a maxed-length reference plus an UNSIGNED label plus a
// verify reason came to 751 bytes and lost the remedy. This drives the actual
// worst case the caps permit, not a plausible one.
func TestRefusalReasonSurvivesTheCapInTheWorstCase(t *testing.T) {
	longRef := "registry.example.invalid:5000/" + strings.Repeat("p", 300) + ":v1.2.3"
	pins := testPins(t, Entry{
		Ref:            longRef,
		Digest:         pauseIndex,
		ManifestDigest: pauseManifest,
		Verified:       false,
		VerifyReason:   strings.Repeat("r", 60),
	})
	v := Decide(pins, longRef, "sha512:"+strings.Repeat("f", 128))
	if !v.Block {
		t.Fatalf("want BLOCK, got %+v", v)
	}
	for _, want := range []string{"UNSIGNED bundle pin", "cannot be compared", "Remedy", "R-IMGPROV"} {
		if !strings.Contains(v.Reason, want) {
			t.Errorf("worst-case reason (%d bytes, cap %d) was truncated before %q: %q",
				len(v.Reason), maxReasonBytes, want, v.Reason)
		}
	}
	if strings.Contains(v.Reason, "attested") {
		t.Errorf("an unsigned entry must never read as attested: %q", v.Reason)
	}
}
