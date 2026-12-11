package verifierreport

import "testing"

func TestLookupKeyMeasuredDumpShapes(t *testing.T) {
	doc := dumpText(criDefaults(), "/usr/lib/containerd/image-verifier/bin")
	cases := []struct {
		name, doc, table, key string
		wantVal               string
		want                  LookupStatus
	}{
		{"bin_dir from our table, not the empty CNI one", doc, TableBinDir, "bin_dir", "/usr/lib/containerd/image-verifier/bin", LookupFound},
		{"bin_dir from the CNI table is the empty one", doc, "plugins.'io.containerd.cri.v1.runtime'.cni", "bin_dir", "", LookupFound},
		{"CRI max_concurrent_downloads", dumpText(map[string]string{"max_concurrent_downloads": "8"}, "x"), TableCRIImages, "max_concurrent_downloads", "8", LookupFound},
		{"transfer table has its own", doc, "plugins.'io.containerd.transfer.v1.local'", "max_concurrent_downloads", "3", LookupFound},
		{"single-quoted table, bare bool", doc, TableCRIImages, "use_local_image_pull", "false", LookupFound},
		{"double-quoted header and value", "[plugins.\"io.containerd.cri.v1.images\"]\nuse_local_image_pull = \"false\"\n", TableCRIImages, "use_local_image_pull", "false", LookupFound},
		{"double-quoted spec against single-quoted doc", doc, `plugins."io.containerd.cri.v1.images"`, "use_local_image_pull", "false", LookupFound},
		{"key missing from its table but present elsewhere", "[a]\nk = 1\n[b]\n", "b", "k", "", LookupAbsent},
		{"table missing", doc, "plugins.'nope'", "bin_dir", "", LookupAbsent},
		{"key twice in the same table", "[a]\nk = 1\nk = 2\n", "a", "k", "", LookupAmbiguous},
		{"same table header twice", "[a]\nk = 1\n[b]\n[a]\nk = 1\n", "a", "k", "", LookupAmbiguous},
		{"key after a different header is not attributed", "[a]\n[b]\nk = 1\n", "a", "k", "", LookupAbsent},
		{"array of tables detaches the key", "[a]\n[[a.items]]\nk = 1\n", "a", "k", "", LookupAbsent},
		{"sub-table is not its parent", "[a.b]\nk = 1\n", "a", "k", "", LookupAbsent},
		{"prefix table is not matched", "[a]\nk = 1\n", "a.b", "k", "", LookupAbsent},
		{"comment and trailing comment", "[a] # c\n# k = 9\nk = 1 # trailing\n", "a", "k", "1", LookupFound},
		{"dotted key is not the key", "[a]\nx.k = 1\n", "a", "k", "", LookupAbsent},
		{"quoted key", "[a]\n'k' = 1\n", "a", "k", "1", LookupFound},
		{"CRLF", "[a]\r\nk = 1\r\n", "a", "k", "1", LookupFound},
		{"header-looking text inside a multi-line string", "[x]\ns = '''\n[a]\nk = 7\n'''\n[a]\nk = 1\n", "a", "k", "1", LookupFound},
		{"header-looking text inside a multi-line array", "[x]\nv = [\n  '[a]',\n  \"k = 9\",\n]\n[a]\nk = 1\n", "a", "k", "1", LookupFound},
		{"non-scalar value", "[a]\nk = [1, 2]\n", "a", "k", "", LookupMalformed},
		{"inline table value", "[a]\nk = { x = 1 }\n", "a", "k", "", LookupMalformed},
		{"unterminated string", "[a]\nk = 'oops\n", "a", "k", "", LookupMalformed},
		{"empty value", "[a]\nk =\n", "a", "k", "", LookupMalformed},
		{"garbage", "\x00\x01 [[[ ===", "a", "k", "", LookupAbsent},
		{"empty document", "", "a", "k", "", LookupAbsent},
		{"bad spec", doc, "plugins.'unterminated", "k", "", LookupBadSpec},
		{"escaped quote in basic string", "[a]\nk = \"x\\\"y\"\n", "a", "k", "x\"y", LookupFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, st := LookupKey(c.doc, c.table, c.key)
			if st != c.want || v != c.wantVal {
				t.Fatalf("got (%q, %d), want (%q, %d)", v, st, c.wantVal, c.want)
			}
		})
	}
}

func TestLookupKeyMalformedDocNeverReturnsValueFromWrongTable(t *testing.T) {
	// A header that does not parse must detach the keys beneath it.
	doc := "[a]\nk = 1\n[a b]\nk = 2\n"
	if v, st := LookupKey(doc, "a", "k"); st != LookupFound || v != "1" {
		t.Fatalf("got (%q,%d)", v, st)
	}
	doc = "[x]\n[a b]\nk = 2\n"
	if _, st := LookupKey(doc, "x", "k"); st != LookupAbsent {
		t.Fatalf("key under an unparseable header was attributed to the previous table")
	}
}

func TestRootArrayContains(t *testing.T) {
	const id = "io.containerd.image-verifier.v1.bindir"
	cases := []struct {
		name, doc string
		want      bool
		st        LookupStatus
	}{
		{"single quoted listed", "disabled_plugins = ['a', '" + id + "']\n[x]\n", true, LookupFound},
		{"double quoted listed", "disabled_plugins = [\"" + id + "\"]\n", true, LookupFound},
		{"multi-line listed", "version = 3\ndisabled_plugins = [\n  'a', # c\n  '" + id + "',\n]\n[x]\n", true, LookupFound},
		{"not listed", "disabled_plugins = ['a']\n", false, LookupFound},
		{"empty", "disabled_plugins = []\n", false, LookupFound},
		{"only in a table", "[t]\ndisabled_plugins = ['" + id + "']\n", false, LookupAbsent},
		{"in a comment only", "disabled_plugins = [\n  'a', # '" + id + "'\n]\n", false, LookupFound},
		{"substring is not a member", "disabled_plugins = ['" + id + "x']\n", false, LookupFound},
		{"absent", "version = 3\n", false, LookupAbsent},
		{"duplicate", "disabled_plugins = []\ndisabled_plugins = []\n", false, LookupAmbiguous},
		{"scalar", "disabled_plugins = 'a'\n", false, LookupMalformed},
		{"unterminated", "disabled_plugins = ['a\n", false, LookupMalformed},
		{"nested", "disabled_plugins = [['a']]\n", false, LookupMalformed},
	}
	for _, c := range cases {
		got, st := RootArrayContains(c.doc, "disabled_plugins", id)
		if got != c.want || st != c.st {
			t.Errorf("%s: got (%v,%v), want (%v,%v)", c.name, got, st, c.want, c.st)
		}
	}
}
