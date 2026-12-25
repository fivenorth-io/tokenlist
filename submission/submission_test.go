package submission

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func entry(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"schemaVersion": 1, "network": "testnet", "assetKey": "BETH",
		"adminParty": "issuer::1220" + strings.Repeat("a", 64), "instrumentId": "BETH",
		"issuerName": "BitSafe", "name": "BETH", "symbol": "BETH", "decimals": 10,
		"logo": "assets/logo.png", "website": "https://example.com", "registryUrl": "https://example.com/registry",
		"wallet": map[string]any{"enabled": true, "visibleByDefault": true},
		"data":   map[string]any{"listed": true}, "pricing": map[string]any{"type": "none"},
	}
	if mutate != nil {
		mutate(m)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func logo(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, image.NewNRGBA(image.Rect(0, 0, 256, 256))); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func otherIssuer(key string) func(map[string]any) {
	return func(m map[string]any) {
		m["assetKey"], m["instrumentId"], m["symbol"], m["name"] = key, key, key, key
		m["adminParty"] = "other::1220" + strings.Repeat("b", 64)
		m["issuerName"] = "Other"
	}
}

func baseRepo(t *testing.T) fstest.MapFS {
	t.Helper()
	return fstest.MapFS{
		"README.md":                    {Data: []byte("readme")},
		"testnet/beth/info.json":       {Data: entry(t, nil)},
		"testnet/beth/assets/logo.png": {Data: logo(t)},
		"mainnet/legacy/logo.svg":      {Data: []byte("<svg/>")},
	}
}

func clone(m fstest.MapFS) fstest.MapFS {
	out := fstest.MapFS{}
	for k, v := range m {
		copied := *v
		out[k] = &copied
	}
	return out
}

func hasFinding(findings []Finding, path, text string) bool {
	for _, f := range findings {
		if f.Path == path && strings.Contains(f.Message, text) {
			return true
		}
	}
	return false
}

func TestCurrentRepositoryPasses(t *testing.T) {
	root := os.DirFS("..")
	report, err := Check(root, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Errors) != 0 {
		t.Fatalf("existing entries fail the submission checks: %v", report.Errors)
	}
	if report.Entries == 0 {
		t.Fatal("found no entries")
	}
}

func TestReportsEveryInvalidEntry(t *testing.T) {
	head := baseRepo(t)
	head["testnet/aaa/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
		otherIssuer("AAA")(m)
		m["decimals"] = 11
	})}
	head["testnet/aaa/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	head["testnet/zzz/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
		otherIssuer("ZZZ")(m)
		m["network"] = "devnet"
	})}
	head["testnet/zzz/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	head["testnet/nologo/info.json"] = &fstest.MapFile{Data: entry(t, otherIssuer("NOLOGO"))}
	report, err := Check(head, nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"testnet/aaa/info.json":    "/decimals",
		"testnet/zzz/info.json":    "matching network",
		"testnet/nologo/info.json": "logo",
	} {
		if !hasFinding(report.Errors, path, want) {
			t.Errorf("no %q error for %s in %v", want, path, report.Errors)
		}
	}
	if hasFinding(report.Errors, "testnet/beth/info.json", "") {
		t.Errorf("valid entry reported: %v", report.Errors)
	}
}

func TestReportsSetAndTransitionErrors(t *testing.T) {
	base := baseRepo(t)
	head := clone(base)
	head["testnet/beth/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) { m["decimals"] = 8 })}
	head["testnet/beth2/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
		m["assetKey"] = "beth"
		m["instrumentId"] = "BETH2"
	})}
	head["testnet/beth2/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(report.Errors, "testnet/beth/info.json", "decimals") {
		t.Errorf("no decimals change error: %v", report.Errors)
	}
	if !hasFinding(report.Errors, "testnet/beth2/info.json", "duplicate asset key, identity, or path (with testnet/beth/info.json)") {
		t.Errorf("no duplicate key error: %v", report.Errors)
	}
}

// secp256k1 keys in lowercase hex DER: the generator and a Canton Data Standard test vector.
const (
	keyG    = "3056301006072a8648ce3d020106052b8104000a0342000479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	keyCDS1 = "3056301006072a8648ce3d020106052b8104000a034200041c05f66cb995dcfb3742bc22dcd7f48d2c8cdbb1314fc8a6eec55120708ac667651e2db08cc4924d42e99cdf9d1544c86b30b13a31e1c824dce2c7af9f58e12d"
)

func TestMainnetNAVNeedsMaxMoveBps(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		source        map[string]any
		fails         bool
	}{
		{"mainnet nav", "mainnet", map[string]any{"provider": "issuer", "providerAssetId": "mainnet:fund-nav", "kind": "nav"}, true},
		{"mainnet nav with maxMoveBps", "mainnet", map[string]any{"provider": "issuer", "providerAssetId": "mainnet:fund-nav", "kind": "nav", "maxMoveBps": 10}, false},
		{"testnet nav", "testnet", map[string]any{"provider": "issuer", "providerAssetId": "testnet:fund-nav", "kind": "nav"}, false},
		{"mainnet issuer reference", "mainnet", map[string]any{"provider": "issuer", "providerAssetId": "mainnet:fund-nav", "kind": "issuer_reference"}, false},
		{"mainnet market nav", "mainnet", map[string]any{"provider": "coingecko", "providerAssetId": "fund", "kind": "nav"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := baseRepo(t)
			head := clone(base)
			name := tc.network + "/fund/info.json"
			head[name] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
				otherIssuer("FUND")(m)
				m["network"], m["issuerKeys"] = tc.network, []any{map[string]any{"kid": "2026-12", "publicKey": keyG}}
				m["pricing"] = map[string]any{"type": "direct", "sources": []any{tc.source}}
			})}
			head[tc.network+"/fund/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
			withBase, err := Check(head, base)
			if err != nil {
				t.Fatal(err)
			}
			withoutBase, err := Check(head, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.fails {
				want = 1
			}
			for _, report := range []Report{withBase, withoutBase} {
				if len(report.Errors) != want || tc.fails && !hasFinding(report.Errors, name, "needs maxMoveBps") {
					t.Errorf("want %d maxMoveBps error, got %v", want, report.Errors)
				}
			}
		})
	}
}

func TestKeepsAKeysCodec(t *testing.T) {
	key := func(kid, publicKey, codec string) map[string]any {
		k := map[string]any{"kid": kid, "publicKey": publicKey}
		if codec != "" {
			k["codec"] = codec
		}
		return k
	}
	card := func(keys ...any) []byte {
		return entry(t, func(m map[string]any) { otherIssuer("FUND")(m); m["issuerKeys"] = keys })
	}
	base := baseRepo(t)
	base["testnet/fund/info.json"] = &fstest.MapFile{Data: card(key("2026-05", keyG, ""))}
	base["testnet/fund/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	for _, tc := range []struct {
		name  string
		keys  []any
		fails bool
	}{
		{"v2 written out", []any{key("2026-05", keyG, "v2-datapoint-hash")}, false},
		{"new v3 key", []any{key("2026-05", keyG, ""), key("2026-11", keyCDS1, "v3-datapoint-hash")}, false},
		{"same key under v3", []any{key("2026-05", keyG, "v3-datapoint-hash")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := clone(base)
			head["testnet/fund/info.json"] = &fstest.MapFile{Data: card(tc.keys...)}
			report, err := Check(head, base)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.fails {
				want = 1
			}
			if len(report.Errors) != want || tc.fails && !hasFinding(report.Errors, "testnet/fund/info.json", "already listed with codec") {
				t.Errorf("want %d codec error, got %v", want, report.Errors)
			}
		})
	}
}

func flags(visible, listed bool) func(map[string]any) {
	return func(m map[string]any) {
		otherIssuer("FUND")(m)
		m["wallet"] = map[string]any{"enabled": true, "visibleByDefault": visible}
		m["data"] = map[string]any{"listed": listed}
	}
}

func TestAForkCannotShowAToken(t *testing.T) {
	const fund, moved = "testnet/fund/info.json", "testnet/moved/info.json"
	both := "set wallet.visibleByDefault and data.listed to false; we turn them on after we've looked at the token"
	for _, tc := range []struct {
		name       string
		base, head func(map[string]any)
		path, want string
	}{
		{"new and hidden", nil, flags(false, false), fund, ""},
		{"new, visible and listed", nil, flags(true, true), fund, both},
		{"new and visible", nil, flags(true, false), fund, "set wallet.visibleByDefault to false; we turn it on after we've looked at the token"},
		{"new and listed", nil, flags(false, true), fund, "set data.listed to false; we turn it on after we've looked at the token"},
		{"turned on", flags(false, false), flags(true, true), fund, both},
		{"one of them turned on", flags(true, false), flags(true, true), fund, "set data.listed to false; we turn it on after we've looked at the token"},
		{"turned on in another folder", flags(false, false), flags(true, true), moved, both},
		{"already on", flags(true, true), func(m map[string]any) { flags(true, true)(m); m["name"] = "New name" }, fund, ""},
		{"already on in another folder", flags(true, true), flags(true, true), moved, ""},
		{"turned off", flags(true, true), flags(false, false), fund, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := baseRepo(t)
			head := clone(base)
			if tc.base != nil {
				base[fund] = &fstest.MapFile{Data: entry(t, tc.base)}
				base["testnet/fund/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
			}
			head[tc.path] = &fstest.MapFile{Data: entry(t, tc.head)}
			head[strings.Replace(tc.path, "info.json", "assets/logo.png", 1)] = &fstest.MapFile{Data: logo(t)}
			ours, err := Check(head, base)
			if err != nil || len(ours.Errors) != 0 {
				t.Fatalf("from our own branch: %v, %v", ours.Errors, err)
			}
			report, err := CheckFork(head, base)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && len(report.Errors) != 0 || tc.want != "" && (len(report.Errors) != 1 || report.Errors[0] != Finding{tc.path, tc.want}) {
				t.Fatalf("want %q, got %v", tc.want, report.Errors)
			}
		})
	}
}

func TestSummaryShowsNewDescriptions(t *testing.T) {
	described := func(key, text string) *fstest.MapFile {
		return &fstest.MapFile{Data: entry(t, func(m map[string]any) {
			m["assetKey"], m["instrumentId"], m["description"] = key, key, text
		})}
	}
	base := baseRepo(t)
	for _, name := range []string{"same", "changed", "new"} {
		base["testnet/"+name+"/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	}
	head := clone(base)
	base["testnet/same/info.json"], base["testnet/changed/info.json"] = described("SAME", "A fund."), described("CHANGED", "A fund.")
	head["testnet/same/info.json"] = &fstest.MapFile{Data: append(described("SAME", "A fund.").Data, '\n')}
	head["testnet/changed/info.json"] = described("CHANGED", "A bond.")
	head["testnet/new/info.json"] = described("NEW", "A <b>dollar</b> [coin](https://example.com).")
	report, err := Check(head, base)
	if err != nil || len(report.Errors) != 0 {
		t.Fatalf("%v, %v", report.Errors, err)
	}
	want := "### Descriptions\n\n- `testnet/changed/info.json`: A bond.\n- `testnet/new/info.json`: A &lt;b&gt;dollar&lt;/b&gt; \\[coin\\]\\(https://example.com\\).\n\n"
	if summary := Markdown(report); !strings.Contains(summary, want) {
		t.Fatalf("want %q in\n%s", want, summary)
	}
}

func TestRejectsNewFilesThatAreNotEntriesOrLogos(t *testing.T) {
	base := baseRepo(t)
	head := clone(base)
	head["testnet/beth/zz_probe_test.go"] = &fstest.MapFile{Data: []byte("package beth")}
	head["testnet/beth/assets/extra.png"] = &fstest.MapFile{Data: logo(t)}
	head["testnet/new/info.json"] = &fstest.MapFile{Data: entry(t, otherIssuer("NEW"))}
	head["testnet/new/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"testnet/beth/zz_probe_test.go", "testnet/beth/assets/extra.png"} {
		if !hasFinding(report.Errors, path, "not an info.json or its logo") {
			t.Errorf("no error for %s in %v", path, report.Errors)
		}
	}
	if len(report.Errors) != 2 {
		t.Errorf("want only the two stray files, got %v", report.Errors)
	}
	report, err = Check(head, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Errors) != 0 {
		t.Errorf("without a base the file rule cannot tell new files from legacy ones: %v", report.Errors)
	}
	head["testnet/bad/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) { otherIssuer("BAD")(m); m["decimals"] = 11 })}
	head["testnet/bad/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	report, err = Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(report.Errors, "testnet/bad/assets/logo.png", "") {
		t.Errorf("the logo of an invalid entry was reported as a stray file: %v", report.Errors)
	}
}

func TestRejectsLocalHosts(t *testing.T) {
	for _, tc := range []struct {
		url   string
		valid bool
	}{
		{"https://example.com", true},
		{"https://registry.example.com/registry", true},
		{"https://127.0.0.1/registry", false},
		{"https://10.0.0.5", false},
		{"https://[::1]/registry", false},
		{"https://localhost", false},
		{"https://api.localhost", false},
		{"https://printer.local", false},
		{"https://registry.internal", false},
		{"https://intranet", false},
		{"https://127.1/registry", false},
		{"https://0x7f.0.0.1/registry", false},
		{"https://router.lan", false},
		{"https://nas.home.arpa", false},
	} {
		for _, field := range []string{"website", "registryUrl"} {
			t.Run(field+" "+tc.url, func(t *testing.T) {
				head := fstest.MapFS{
					"testnet/beth/info.json":       {Data: entry(t, func(m map[string]any) { m[field] = tc.url })},
					"testnet/beth/assets/logo.png": {Data: logo(t)},
				}
				report, err := Check(head, nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := len(report.Errors) == 0; got != tc.valid {
					t.Fatalf("valid=%v, errors=%v", tc.valid, report.Errors)
				}
			})
		}
	}
}

func TestWarnsOnLookalikes(t *testing.T) {
	base := baseRepo(t)
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		warn   bool
	}{
		{"same symbol other issuer", func(m map[string]any) { otherIssuer("XYZ")(m); m["symbol"] = "b-eth" }, true},
		{"same name other issuer", func(m map[string]any) { otherIssuer("XYZ")(m); m["name"] = "Beth" }, true},
		{"reserved word as symbol", func(m map[string]any) { otherIssuer("XYZ")(m); m["symbol"] = "CC" }, true},
		{"other network", func(m map[string]any) {
			otherIssuer("XYZ")(m)
			m["symbol"] = "BETH"
			m["network"] = "devnet"
		}, false},
		{"distinct", otherIssuer("XYZ"), false},
		{"same issuer", func(m map[string]any) { m["assetKey"], m["instrumentId"] = "XYZ", "XYZ" }, false},
		{"Cyrillic symbol", func(m map[string]any) { otherIssuer("XYZ")(m); m["symbol"] = "USD\u0421" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := clone(base)
			data := entry(t, tc.mutate)
			var meta struct{ Network string }
			if err := json.Unmarshal(data, &meta); err != nil {
				t.Fatal(err)
			}
			head[meta.Network+"/xyz/info.json"] = &fstest.MapFile{Data: data}
			head[meta.Network+"/xyz/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
			report, err := Check(head, base)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Errors) != 0 {
				t.Fatalf("unexpected errors: %v", report.Errors)
			}
			if got := len(report.Warnings) > 0; got != tc.warn {
				t.Fatalf("warn=%v, warnings=%v", tc.warn, report.Warnings)
			}
		})
	}
}

func TestClassifiesChanges(t *testing.T) {
	base := baseRepo(t)
	head := clone(base)
	head["README.md"] = &fstest.MapFile{Data: []byte("changed")}
	head[".git"] = &fstest.MapFile{Data: []byte("gitdir: /elsewhere")}
	head[".github/workflows/validate.yml"] = &fstest.MapFile{Data: []byte("on: push")}
	head["testnet/beth/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) { m["name"] = "Bitsafe ETH" })}
	head["testnet/new/info.json"] = &fstest.MapFile{Data: entry(t, otherIssuer("NEW"))}
	head["testnet/new/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	delete(head, "mainnet/legacy/logo.svg")
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Added) != 1 || report.Added[0].Path != "testnet/new/info.json" || report.Added[0].AssetKey != "NEW" {
		t.Errorf("added: %+v", report.Added)
	}
	if strings.Join(report.Modified, ",") != "testnet/beth/info.json" {
		t.Errorf("modified: %v", report.Modified)
	}
	if strings.Join(report.Deleted, ",") != "mainnet/legacy/logo.svg" {
		t.Errorf("deleted: %v", report.Deleted)
	}
	if strings.Join(report.NonData, ",") != ".github/workflows/validate.yml,README.md" {
		t.Errorf("non-data: %v", report.NonData)
	}
	summary := Markdown(report)
	for _, want := range []string{"NEW", "testnet/beth/info.json", ".github/workflows/validate.yml", "mainnet/legacy/logo.svg"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary misses %q:\n%s", want, summary)
		}
	}
}

func TestWarnsWhenAnExistingEntryCopiesAnotherIssuer(t *testing.T) {
	base := baseRepo(t)
	base["testnet/xyz/info.json"] = &fstest.MapFile{Data: entry(t, otherIssuer("XYZ"))}
	base["testnet/xyz/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	head := clone(base)
	head["testnet/xyz/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) { otherIssuer("XYZ")(m); m["symbol"] = "BETH" })}
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(report.Warnings, "testnet/xyz/info.json", "symbol \"BETH\" looks like testnet/beth/info.json") {
		t.Fatalf("no warning for a modified entry: %v", report.Warnings)
	}
}

func TestSummaryEscapesSubmittedText(t *testing.T) {
	base := baseRepo(t)
	head := clone(base)
	head["testnet/xyz/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
		otherIssuer("XYZ")(m)
		m["name"] = "![ok](https://example.com/pass.png) | <b>x</b>"
	})}
	head["testnet/xyz/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	summary := Markdown(report)
	for _, raw := range []string{"![ok](", "<b>", "| <b>", "x</b>"} {
		if strings.Contains(summary, raw) {
			t.Errorf("summary keeps %q:\n%s", raw, summary)
		}
	}
	if !strings.Contains(summary, "\\!\\[ok\\]") {
		t.Errorf("summary drops the escaped name:\n%s", summary)
	}
}
