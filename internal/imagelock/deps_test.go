package imagelock

import (
	"errors"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const modulePath = "github.com/kairos-io/provider-kubernetes"

// moduleRoot is the repository root, relative to this package's directory.
const moduleRoot = "../.."

// verifierCmd is the root-exec'd containerd bindir verifier.
const verifierCmd = modulePath + "/cmd/provider-kubernetes-image-verifier"

// TestVerifierClosureIsAnAllowList_VerifierMustNotImportImageimport is the TCB
// gate for ADR-20-A1. cmd/provider-kubernetes-image-verifier is exec'd by
// containerd AS ROOT on every image pull and any non-zero exit refuses the
// pull, so its dependency closure is trusted computing base. It must therefore
// NOT import internal/imageimport (nor, through anything, internal/kubeadm,
// os/exec, archive/tar or logrus): the non-stdlib closure over this module's
// own packages must be EXACTLY the allow-list below. It is an allow-list, not a
// denylist of known offenders, so a fifth surprising import fails here too. If
// you are adding an entry on purpose, that is a security review item, not a
// test fix.
func TestVerifierClosureIsAnAllowList_VerifierMustNotImportImageimport(t *testing.T) {
	want := []string{
		"golang.org/x/sys/unix",
		"internal/hostexec",
		"internal/imagelock",
		"internal/imageverifier",
		"version",
	}

	// We ship amd64 and arm64: a file selected only on one of them must not
	// slip into the root-exec'd closure unseen, so check each target.
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) { checkVerifierClosure(t, arch, want) })
	}
}

func checkVerifierClosure(t *testing.T, arch string, want []string) {
	t.Helper()
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", arch, false

	nonStd := map[string]bool{}
	direct := map[string]bool{}
	seen := map[string]bool{}
	var visit func(importPath string)
	visit = func(importPath string) {
		if seen[importPath] {
			return
		}
		seen[importPath] = true
		rel := strings.TrimPrefix(importPath, modulePath+"/")
		pkg, err := ctx.ImportDir(filepath.Join(moduleRoot, filepath.FromSlash(rel)), 0)
		if err != nil {
			t.Fatalf("ImportDir(%s) for %s: %v", rel, arch, err)
		}
		for _, imp := range pkg.Imports {
			direct[imp] = true
			switch {
			case strings.HasPrefix(imp, modulePath+"/"):
				nonStd[strings.TrimPrefix(imp, modulePath+"/")] = true
				visit(imp)
			case !isStdlib(imp):
				// Third-party: recorded, not descended into (the allow-list
				// pins the exact set, which is what bounds it).
				nonStd[imp] = true
			}
		}
	}
	visit(verifierCmd)

	var got []string
	for k := range nonStd {
		got = append(got, k)
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("verifier non-stdlib closure (%s) = %v, want exactly %v.\n"+
			"cmd/provider-kubernetes-image-verifier runs as root on every image pull and must not import "+
			"internal/imageimport (or anything that drags in internal/kubeadm, os/exec, archive/tar or logrus); "+
			"the images.lock reader lives in the leaf package internal/imagelock for this reason.", arch, got, want)
	}
	for _, banned := range []string{"os/exec", "archive/tar", "github.com/sirupsen/logrus"} {
		if direct[banned] {
			t.Errorf("a package in the verifier closure imports %s directly; the root-exec'd verifier must not link it", banned)
		}
	}
}

func isStdlib(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return !strings.Contains(first, ".")
}

// parseProductionFiles parses every non-test Go file in dir.
func parseProductionFiles(t *testing.T, dir string) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files[name] = f
	}
	if len(files) == 0 {
		t.Fatalf("no production files found in %s", dir)
	}
	return fset, files
}

// TestSeamsAreNeverAssignedInProductionCode: rootPath, expectedOwnerUID,
// fstatFn and readOnlyOverride are test seams. They may be DECLARED in
// production code but never assigned, so nothing in the shipped binary can
// relocate the trust root.
func TestSeamsAreNeverAssignedInProductionCode(t *testing.T) {
	seams := map[string]bool{"rootPath": true, "expectedOwnerUID": true, "fstatFn": true, "readOnlyOverride": true}
	fset, files := parseProductionFiles(t, ".")
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			report := func(e ast.Expr, pos token.Pos) {
				if id, ok := e.(*ast.Ident); ok && seams[id.Name] {
					t.Errorf("%s: seam %q is assigned in production code", fset.Position(pos), id.Name)
				}
			}
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					report(lhs, x.Pos())
				}
			case *ast.IncDecStmt:
				report(x.X, x.Pos())
			case *ast.RangeStmt:
				if x.Key != nil {
					report(x.Key, x.Pos())
				}
				if x.Value != nil {
					report(x.Value, x.Pos())
				}
			case *ast.UnaryExpr:
				// Taking the address would let something assign through it.
				if x.Op == token.AND {
					report(x.X, x.Pos())
				}
			}
			return true
		})
		_ = name
	}
}

// Snapshots of the seams taken at package init, before any test can touch
// them, so the declared-defaults check cannot be fooled by test ordering.
var (
	initRootPath         = rootPath
	initExpectedOwnerUID = expectedOwnerUID
	initReadOnlyIsNil    = readOnlyOverride == nil
	initFstatPtr         = reflect.ValueOf(fstatFn).Pointer()
)

func TestSeamDeclaredDefaults(t *testing.T) {
	if initRootPath != "/" {
		t.Errorf("rootPath default = %q, want \"/\"", initRootPath)
	}
	if initExpectedOwnerUID != 0 {
		t.Errorf("expectedOwnerUID default = %d, want 0", initExpectedOwnerUID)
	}
	if !initReadOnlyIsNil {
		t.Error("readOnlyOverride default is not nil")
	}
	if want := reflect.ValueOf(unix.Fstat).Pointer(); initFstatPtr != want {
		t.Error("fstatFn default is not unix.Fstat")
	}
}

// TestExportedSurfaceAllowList pins the package's exported identifiers. The
// package must not export any way to set the walk root, the expected uid, fstat
// or the read-only override (no Options struct, no WithRoot, no exported vars,
// no setters): that would be a runtime-reachable relocation of the trust root
// in a binary that runs as root on every pull.
func TestExportedSurfaceAllowList(t *testing.T) {
	want := []string{
		"Bundle",
		"ErrNotBundled",
		"Image",
		"Lock",
		"LoadPins",
		"LockPath",
		"NewRefusal",
		"ParseLock",
		"Pin",
		"Reason",
		"ReasonAnchorUnsafe",
		"ReasonConfigDigest",
		"ReasonCtrFailed",
		"ReasonDeadline",
		"ReasonDevice",
		"ReasonDirUnsafe",
		"ReasonLockInvalid",
		"ReasonLockMissing",
		"ReasonManifest",
		"ReasonMissing",
		"ReasonMode",
		"ReasonNotRegular",
		"ReasonOwner",
		"ReasonSize",
		"ReasonSymlink",
		"ReasonTarStructure",
		"Refusal",
		"VerifiedBy",
		"Walk",
		"Bundle.Close",
		"Bundle.LockData",
		"Bundle.Notes",
		"Bundle.OpenTarball",
		"Bundle.ReadOnly",
		"Bundle.Unlisted",
		"Image.Digest",
		"Image.ManifestDigest",
		"Image.Ref",
		"Image.Tarball",
		"Image.Verified",
		"Image.VerifyReason",
		"Lock.ImageRepository",
		"Lock.Images",
		"Lock.KubernetesVersion",
		"Lock.VerifiedBy",
		"Pin.Digest",
		"Pin.ManifestDigest",
		"Pin.Ref",
		"Pin.Verified",
		"Pin.VerifyReason",
		"VerifiedBy.Identity",
		"VerifiedBy.Issuer",
	}
	sort.Strings(want)

	// Parse the linux and the non-linux files alike (Walk is declared in each).
	_, files := parseProductionFiles(t, ".")
	got := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					got[d.Name.Name] = true
				}
				// Methods of exported types count too, qualified by receiver.
				if d.Recv != nil && d.Name.IsExported() && len(d.Recv.List) == 1 {
					if rt := receiverTypeName(d.Recv.List[0].Type); ast.IsExported(rt) {
						got[rt+"."+d.Name.Name] = true
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							got[s.Name.Name] = true
							collectMembers(s, got)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								got[n.Name] = true
							}
						}
					}
				}
			}
		}
	}
	var gotList []string
	for k := range got {
		gotList = append(gotList, k)
	}
	sort.Strings(gotList)
	if !slices.Equal(gotList, want) {
		t.Errorf("exported surface = %v, want exactly %v; widening it needs a security review (see doc.go)", gotList, want)
	}
}

// receiverTypeName returns the base type name of a method receiver.
func receiverTypeName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
}

// collectMembers records Type.Member for the exported fields of an exported
// struct and the exported methods of an exported interface, so a leaked field
// or interface method (a WalkRoot() on Bundle) is part of the pinned surface.
func collectMembers(s *ast.TypeSpec, got map[string]bool) {
	var fields *ast.FieldList
	switch x := s.Type.(type) {
	case *ast.StructType:
		fields = x.Fields
	case *ast.InterfaceType:
		fields = x.Methods
	}
	if fields == nil {
		return
	}
	for _, fl := range fields.List {
		for _, n := range fl.Names {
			if n.IsExported() {
				got[s.Name.Name+"."+n.Name] = true
			}
		}
	}
}

// TestSingleImagesLockReader enforces the one-reader rule: no production Go
// file outside internal/imagelock may contain the images.lock literal. The e2e helpers under
// test/ legitimately plant their own locks, and _test.go files are exempt.
func TestSingleImagesLockReader(t *testing.T) {
	root, err := filepath.Abs(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(root, "internal", "imagelock")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch {
			case path == own, path == filepath.Join(root, "test"):
				return fs.SkipDir
			case strings.HasPrefix(d.Name(), ".") && path != root, d.Name() == "node_modules", d.Name() == "vendor", d.Name() == "bin":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// Scan string literals, not comments: prose legitimately mentions the
		// file by name, and diagnostics quote it ("images.lock pins ..."), but a
		// path-like literal (no whitespace) is what could be handed to an open.
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if perr != nil {
			return perr
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING &&
				strings.Contains(lit.Value, "images.lock") && !strings.ContainsAny(lit.Value, " \t") {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s names images.lock in a string literal; internal/imagelock must be the ONLY reader (a second reader could enforce an attacker's pinning)", rel)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestParseLockRejectsNonSHA256Digests is the coupling to the verifier's
// refuse-unknown-algorithm policy: internal/imageverifier/verifier.go states
// that ParseLock constraining every lock digest to canonical sha256 is
// load-bearing for refusing any non-sha256 digest offered at pull time. Do not
// relax this to accept other algorithms or non-canonical spellings without
// revisiting that decision.
func TestParseLockRejectsNonSHA256Digests(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	for name, bad := range map[string]string{
		"sha512":         "sha512:" + strings.Repeat("a", 128),
		"uppercase hex":  "sha256:" + strings.Repeat("A", 64),
		"short payload":  "sha256:" + strings.Repeat("a", 63),
		"long payload":   "sha256:" + strings.Repeat("a", 65),
		"no algorithm":   strings.Repeat("a", 64),
		"empty":          "",
		"padded":         " " + good,
		"sha256 trailer": good + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			for field, mutate := range map[string]func(*Lock){
				"digest":         func(l *Lock) { l.Images[0].Digest = bad },
				"manifestDigest": func(l *Lock) { l.Images[0].ManifestDigest = bad },
			} {
				l, _ := validLockDoc()
				mutate(&l)
				if _, err := ParseLock(renderLock(l)); err == nil {
					t.Errorf("%s=%q: ParseLock accepted a non-canonical-sha256 digest", field, bad)
				}
			}
		})
	}
}

// TestReasonValuesArePinned pins every Reason string: they reach logs, status
// fields and e2e assertions, so a rename must not be silent.
func TestReasonValuesArePinned(t *testing.T) {
	for got, want := range map[Reason]string{
		ReasonDirUnsafe:    "dir-unsafe",
		ReasonAnchorUnsafe: "anchor-unsafe",
		ReasonLockMissing:  "lock-missing",
		ReasonLockInvalid:  "lock-invalid",
		ReasonMissing:      "missing",
		ReasonSymlink:      "symlink",
		ReasonNotRegular:   "not-regular",
		ReasonOwner:        "owner",
		ReasonMode:         "mode",
		ReasonSize:         "size",
		ReasonDevice:       "device",
		ReasonTarStructure: "tar-structure",
		ReasonManifest:     "manifest",
		ReasonConfigDigest: "config-digest",
		ReasonCtrFailed:    "ctr-failed",
		ReasonDeadline:     "deadline",
	} {
		if string(got) != want {
			t.Errorf("Reason %q changed, want %q", got, want)
		}
	}
	if n := 16; len(map[Reason]bool{
		ReasonDirUnsafe: true, ReasonAnchorUnsafe: true, ReasonLockMissing: true, ReasonLockInvalid: true,
		ReasonMissing: true, ReasonSymlink: true, ReasonNotRegular: true, ReasonOwner: true, ReasonMode: true,
		ReasonSize: true, ReasonDevice: true, ReasonTarStructure: true, ReasonManifest: true,
		ReasonConfigDigest: true, ReasonCtrFailed: true, ReasonDeadline: true,
	}) != n {
		t.Errorf("the Reason enum is not %d distinct values", n)
	}
}

// TestRefusalRoundTripsEveryReason pairs NewRefusal with Refusal. The pair is
// what carries the fine-grained reason across a package boundary: doImport
// falls back to ReasonDirUnsafe for any error Refusal does not recognize, so a
// Refusal that stopped matching would collapse every distinct cause into
// dir-unsafe in the journal and in status, and the fallback would make that
// invisible. Asserting the round trip for every member is what makes the
// collapse detectable.
func TestRefusalRoundTripsEveryReason(t *testing.T) {
	for _, r := range []Reason{
		ReasonDirUnsafe, ReasonAnchorUnsafe, ReasonLockMissing, ReasonLockInvalid,
		ReasonMissing, ReasonSymlink, ReasonNotRegular, ReasonOwner, ReasonMode,
		ReasonSize, ReasonDevice, ReasonTarStructure, ReasonManifest,
		ReasonConfigDigest, ReasonCtrFailed, ReasonDeadline,
	} {
		gotR, gotD, ok := Refusal(NewRefusal(r, "detail for "+string(r)))
		if !ok {
			t.Errorf("Refusal did not recognize a NewRefusal(%q)", r)
			continue
		}
		if gotR != r || gotD != "detail for "+string(r) {
			t.Errorf("Refusal round trip for %q = (%q, %q), want (%q, %q)",
				r, gotR, gotD, r, "detail for "+string(r))
		}
	}
	// A plain error must NOT be mistaken for a refusal: that is the branch
	// doImport relies on to fall back, and it must stay distinguishable.
	if _, _, ok := Refusal(errors.New("something else")); ok {
		t.Error("Refusal matched a plain error; the caller's fallback branch would never run")
	}
}

func TestWalkNotesAreBounded(t *testing.T) {
	var w walkNotes
	for range 3 * maxWalkNotes {
		w.add("x")
	}
	if len(w.notes) != maxWalkNotes {
		t.Fatalf("len(notes) = %d, want cap %d", len(w.notes), maxWalkNotes)
	}
}

// productionGoFiles calls fn for every non-test Go file under the module root,
// skipping hidden directories, vendor, node_modules and bin.
func productionGoFiles(t *testing.T, fn func(rel string, f *ast.File)) {
	t.Helper()
	root, err := filepath.Abs(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if (strings.HasPrefix(d.Name(), ".") && path != root) || d.Name() == "node_modules" || d.Name() == "vendor" || d.Name() == "bin" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if perr != nil {
			return perr
		}
		rel, _ := filepath.Rel(root, path)
		fn(filepath.ToSlash(rel), f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// lockPathConcatOnly lists the production files outside internal/imagelock
// that may mention imagelock.LockPath, and ONLY as an operand of string
// concatenation (diagnostic text). Anything else, such as handing it to an
// open call, is a second reader.
var lockPathConcatOnly = map[string]bool{
	"cmd/provider-kubernetes-image-verifier/main.go": true,
}

// TestLockPathIsNotUsedOutsideImagelock closes the accidental second-reader
// path: os.ReadFile(imagelock.LockPath) has no images.lock string literal, so
// the literal scan cannot see it.
func TestLockPathIsNotUsedOutsideImagelock(t *testing.T) {
	productionGoFiles(t, func(rel string, f *ast.File) {
		if strings.HasPrefix(rel, "internal/imagelock/") || strings.HasPrefix(rel, "test/") {
			return
		}
		local := ""
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == modulePath+"/internal/imagelock" {
				local = "imagelock"
				if imp.Name != nil {
					local = imp.Name.Name
				}
			}
		}
		if local == "" {
			return
		}
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "LockPath" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == local {
					concat := false
					if len(stack) > 0 {
						if be, ok := stack[len(stack)-1].(*ast.BinaryExpr); ok && be.Op == token.ADD {
							concat = true
						}
					}
					if !lockPathConcatOnly[rel] || !concat {
						t.Errorf("%s uses imagelock.LockPath outside a message concatenation; internal/imagelock must be the ONLY reader of images.lock", rel)
					}
				}
			}
			stack = append(stack, n)
			return true
		})
	})
}

// TestNewRefusalIsReferencedOnlyFromTests: a refusal synthesized in production
// code could switch off the verifier's fail-open path (see NewRefusal).
func TestNewRefusalIsReferencedOnlyFromTests(t *testing.T) {
	productionGoFiles(t, func(rel string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Recv == nil && x.Name.Name == "NewRefusal" && rel == "internal/imagelock/reason.go" {
					return false // the declaration itself; skip its name, not its body
				}
			case *ast.Ident:
				if x.Name == "NewRefusal" {
					t.Errorf("%s references NewRefusal in production code; it is for tests only", rel)
				}
			}
			return true
		})
	})
}

func TestNewRefusalRejectsReasonOutsideTheEnum(t *testing.T) {
	r, d, ok := Refusal(NewRefusal(Reason("whatever"), "d"))
	if !ok || r != ReasonDirUnsafe || d != "d" {
		t.Fatalf("got (%q,%q,%v), want the dir-unsafe fallback", r, d, ok)
	}
}

// TestKnownReasonsMatchesDeclaredConstants fails if a Reason constant is
// declared without being added to knownReasons.
func TestKnownReasonsMatchesDeclaredConstants(t *testing.T) {
	_, files := parseProductionFiles(t, ".")
	declared := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "Reason" {
					for _, n := range vs.Names {
						declared[n.Name] = true
					}
				}
			}
		}
	}
	if len(declared) != len(knownReasons) {
		t.Errorf("%d Reason constants declared, knownReasons has %d", len(declared), len(knownReasons))
	}
}
