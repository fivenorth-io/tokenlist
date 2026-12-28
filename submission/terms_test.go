package submission

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const testTermsPath = "terms/test-terms.md"

func testKey(b byte) (*secp256k1.PrivateKey, string) {
	key := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return key, "3056301006072a8648ce3d020106052b8104000a034200" + hex.EncodeToString(key.PubKey().SerializeUncompressed())
}

func testStatement(publicKey string) Statement {
	return Statement{
		LegalName: "Other Fund Ltd", TermsVersion: "2026-12-01", TermsPath: testTermsPath, Assets: []string{"FUND"},
		PublicKey: publicKey, Kid: "fund-1", Network: "testnet", AdminParty: "other::1220" + strings.Repeat("b", 64),
		Signer: "Jane Doe", Title: "Director", Email: "nav@example.com", Date: "2026-12-19",
	}
}

func signStatement(key *secp256k1.PrivateKey, s Statement) Acceptance {
	digest := s.Digest()
	return Acceptance{Statement: s.Lines(), Signature: hex.EncodeToString(ecdsa.Sign(key, digest[:]).Serialize())}
}

func highS(t *testing.T, signature string) string {
	t.Helper()
	der, err := hex.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	sig.S.Sub(secp256k1.Params().N, sig.S)
	if der, err = asn1.Marshal(sig); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(der)
}

func issuerKey(kid, publicKey string) map[string]any {
	return map[string]any{"kid": kid, "publicKey": publicKey}
}

func termsBase(t *testing.T) fstest.MapFS {
	t.Helper()
	data, err := os.ReadFile("testdata/test-terms.md")
	if err != nil {
		t.Fatal(err)
	}
	base := baseRepo(t)
	base[testTermsPath] = &fstest.MapFile{Data: data}
	return base
}

func addFund(t *testing.T, repo fstest.MapFS, folder, assetKey string, keys ...any) {
	t.Helper()
	repo["testnet/"+folder+"/info.json"] = &fstest.MapFile{Data: entry(t, func(m map[string]any) {
		otherIssuer(assetKey)(m)
		m["issuerKeys"] = keys
	})}
	repo["testnet/"+folder+"/assets/logo.png"] = &fstest.MapFile{Data: logo(t)}
}

func TestStatementText(t *testing.T) {
	_, publicKey := testKey(1)
	s := testStatement(publicKey)
	want := "loop-issuer-terms-acceptance-1\n" +
		"Other Fund Ltd accepts the Loop Issuer Terms, version 2026-12-01, available at https://github.com/fivenorth-io/tokenlist/blob/main/terms/test-terms.md. The individual named below is authorized to accept them on the Issuer's behalf.\n" +
		"\n" +
		"Issuer legal name: Other Fund Ltd\n" +
		"Digital Asset(s): FUND\n" +
		"Issuer Key (public key): " + publicKey + "\n" +
		"Key ID: fund-1\n" +
		"Network: testnet\n" +
		"Admin party: other::1220" + strings.Repeat("b", 64) + "\n" +
		"Name of authorized individual: Jane Doe\n" +
		"Title: Director\n" +
		"Notice email: nav@example.com\n" +
		"Date: 2026-12-19"
	if got := acceptancePrefix + strings.Join(s.Lines(), "\n"); got != want {
		t.Errorf("message:\n%s", got)
	}
	if s.Digest() != sha256.Sum256([]byte(want)) {
		t.Error("the digest isn't SHA-256 of the message")
	}
	if s.FileName() != "terms-2026-12-01-fund-1.json" {
		t.Errorf("file name %s", s.FileName())
	}
}

func TestParseStatement(t *testing.T) {
	_, publicKey := testKey(1)
	s := testStatement(publicKey)
	s.Assets = []string{"FUND", "FUND 2"}
	if got, err := ParseStatement(s.Lines()); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("got %+v, %v", got, err)
	}
	bidi := string(rune(0x202e))
	for name, mutate := range map[string]func(*Statement){
		"empty title":                 func(s *Statement) { s.Title = "" },
		"space before a name":         func(s *Statement) { s.Signer = " Jane Doe" },
		"long legal name":             func(s *Statement) { s.LegalName = strings.Repeat("a", 129) },
		"bidi override":               func(s *Statement) { s.LegalName = "Fund" + bidi + "Ltd" },
		"newline":                     func(s *Statement) { s.Title = "Director\nTitle: CEO" },
		"invalid UTF-8":               func(s *Statement) { s.Signer = "Jane \xff" },
		"no assets":                   func(s *Statement) { s.Assets = nil },
		"asset with a comma":          func(s *Statement) { s.Assets = []string{"FUND,2"} },
		"email without a dot":         func(s *Statement) { s.Email = "nav@example" },
		"email with a space":          func(s *Statement) { s.Email = "nav ops@example.com" },
		"date":                        func(s *Statement) { s.Date = "2026-12-1" },
		"version":                     func(s *Statement) { s.TermsVersion = "v1" },
		"terms outside the repo":      func(s *Statement) { s.TermsPath = "../terms.md" },
		"terms outside terms/":        func(s *Statement) { s.TermsPath = "submission/testdata/test-terms.md" },
		"terms name with a dot first": func(s *Statement) { s.TermsPath = "terms/.version" },
		"terms name with a dot last":  func(s *Statement) { s.TermsPath = "terms/v1." },
		"terms path with space":       func(s *Statement) { s.TermsPath = "terms/test terms.md" },
		"dated before the terms":      func(s *Statement) { s.Date = "2026-11-30" },
	} {
		changed := s
		mutate(&changed)
		if _, err := ParseStatement(changed.Lines()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, mutate := range map[string]func([]string) []string{
		"line missing":       func(l []string) []string { return l[:len(l)-1] },
		"line added":         func(l []string) []string { return append(l, "") },
		"no blank line":      func(l []string) []string { l[1] = "-"; return l },
		"other label":        func(l []string) []string { l[9] = "Role: Director"; return l },
		"other sentence":     func(l []string) []string { l[0] = strings.Replace(l[0], " accepts ", " agrees to ", 1); return l },
		"other legal name":   func(l []string) []string { l[0] = "Fund Ltd" + strings.TrimPrefix(l[0], "Other Fund Ltd"); return l },
		"other terms host":   func(l []string) []string { l[0] = strings.Replace(l[0], "github.com", "example.com", 1); return l },
		"sentence ends here": func(l []string) []string { l[0] = strings.Split(l[0], ". ")[0] + "."; return l },
		"other second sentence": func(l []string) []string {
			l[0] = strings.Replace(l[0], " is authorized ", " isn't authorized ", 1)
			return l
		},
		"more after the sentence": func(l []string) []string { l[0] += " Until 2027."; return l },
	} {
		if _, err := ParseStatement(mutate(s.Lines())); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTermsVersion(t *testing.T) {
	for data, want := range map[string]string{
		"# Terms\n\nVersion: 2026-12-01\n":           "2026-12-01",
		"# Terms\r\n\r\n  Version: 2026-12-01  \r\n": "2026-12-01",
		"Version: 2026-12-01\nVersion: 2027-01-01\n": "2026-12-01",
		"# Terms\n":                                          "",
		"Version: December 1, 2026\n":                        "",
		"Version:2026-12-01\n":                               "",
		"**Version:** 2026-12-01\n":                          "",
		"Version: 2026-12-01 (draft)\nVersion: 2026-12-02\n": "",
	} {
		got, err := TermsVersion([]byte(data))
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", data, got, err)
		}
	}
}

func TestTermsFilesEndInTheStatementOfTheKit(t *testing.T) {
	files, err := os.ReadDir("../terms")
	if err != nil || len(files) == 0 {
		t.Fatalf("%d terms files, %v", len(files), err)
	}
	for _, f := range files {
		name := "terms/" + f.Name()
		data, err := os.ReadFile("../" + name)
		if err != nil {
			t.Fatal(err)
		}
		version, err := TermsVersion(data)
		if err != nil || !ValidTermsPath(name) {
			t.Errorf("%s: version %q, %v", name, version, err)
		}
		want := Statement{LegalName: "[Issuer legal name]", TermsVersion: version, TermsPath: name}.Lines()[0]
		for _, label := range statementLabels {
			want += "\n" + strings.TrimSpace(label)
		}
		got := strings.Join(strings.FieldsFunc(strings.ReplaceAll(string(data), "’", "'"), func(r rune) bool { return r == '\r' || r == '\n' }), "\n")
		if !strings.HasSuffix(got, "\n"+want) {
			t.Errorf("%s doesn't end in\n%s", name, want)
		}
	}
}

func TestEmailOnSite(t *testing.T) {
	for _, tc := range []struct {
		email, website string
		ok             bool
	}{
		{"nav@example.com", "https://example.com", true},
		{"nav@example.com", "https://www.example.com/fund", true},
		{"nav@ops.example.com", "https://example.com", true},
		{"nav@EXAMPLE.com", "https://Example.COM./", true},
		{"jane@gmail.com", "https://example.com", false},
		{"nav@notexample.com", "https://example.com", false},
		{"nav@example.com", "https://notexample.com", false},
		{"nav@localhost", "https://localhost", false},
		{"nav", "https://example.com", false},
	} {
		if got := EmailOnSite(tc.email, tc.website); got != tc.ok {
			t.Errorf("%s on %s: %v", tc.email, tc.website, got)
		}
	}
}

func TestCheckTerms(t *testing.T) {
	key, publicKey := testKey(1)
	oldKey, oldPublicKey := testKey(2)
	const card, file = "testnet/fund/info.json", "testnet/fund/terms-2026-12-01-fund-1.json"
	signed := func(mutate func(*Statement)) []byte {
		s := testStatement(publicKey)
		if mutate != nil {
			mutate(&s)
		}
		return signStatement(key, s).Encode()
	}
	for _, tc := range []struct {
		name     string
		setup    func(base, head fstest.MapFS)
		accepted []string
		problems map[string]string
	}{
		{"signed", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(nil)}
		}, []string{file}, nil},
		{"CRLF", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: bytes.ReplaceAll(signed(nil), []byte("\n"), []byte("\r\n"))}
		}, []string{file}, nil},
		{"missing", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
		}, nil, map[string]string{card: `issuer key "fund-1" is new on this entry, so the PR needs a terms acceptance signed with it that lists "FUND"`}},
		{"signed with another key", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signStatement(oldKey, testStatement(publicKey)).Encode()}
		}, nil, map[string]string{file: `the signature doesn't verify with issuer key "fund-1"`, card: "is new"}},
		{"changed after signing", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			a := signStatement(key, testStatement(publicKey))
			a.Statement[9] = "Title: Chief Executive Officer"
			head[file] = &fstest.MapFile{Data: a.Encode()}
		}, nil, map[string]string{file: "doesn't verify", card: "is new"}},
		{"terms only on the PR branch", func(base, head fstest.MapFS) {
			delete(base, testTermsPath)
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(nil)}
		}, nil, map[string]string{file: "the base branch has no terms file terms/test-terms.md", card: "is new"}},
		{"another version", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/fund/terms-2026-11-01-fund-1.json"] = &fstest.MapFile{Data: signed(func(s *Statement) { s.TermsVersion = "2026-11-01" })}
		}, nil, map[string]string{"testnet/fund/terms-2026-11-01-fund-1.json": "terms/test-terms.md isn't version 2026-11-01 of the terms", card: "is new"}},
		{"another issuer's asset", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Assets = []string{"BETH"} })}
		}, nil, map[string]string{file: `"BETH" isn't an entry of this admin party in testnet that lists issuer key "fund-1"`, card: "is new"}},
		{"email elsewhere", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Email = "jane@gmail.com" })}
		}, nil, map[string]string{file: `Notice email "jane@gmail.com" isn't on the domain of FUND's website`, card: "is new"}},
		{"another kid", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/fund/terms-2026-12-01-fund-2.json"] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Kid = "fund-2" })}
		}, nil, map[string]string{"testnet/fund/terms-2026-12-01-fund-2.json": `testnet/fund/info.json lists the key as "fund-1", not "fund-2"`, card: "is new"}},
		{"another file name", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/fund/terms-fund.json"] = &fstest.MapFile{Data: signed(nil)}
		}, nil, map[string]string{"testnet/fund/terms-fund.json": "the statement belongs next to the entry of an asset it lists, such as testnet/fund/terms-2026-12-01-fund-1.json", card: "is new"}},
		{"in another network's folder", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head["mainnet/fund/terms-2026-12-01-fund-1.json"] = &fstest.MapFile{Data: signed(nil)}
		}, nil, map[string]string{"mainnet/fund/terms-2026-12-01-fund-1.json": "belongs next to the entry of an asset it lists", card: "is new"}},
		{"in another entry's folder", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/beth/terms-2026-12-01-fund-1.json"] = &fstest.MapFile{Data: signed(nil)}
		}, nil, map[string]string{"testnet/beth/terms-2026-12-01-fund-1.json": "belongs next to the entry of an asset it lists", card: "is new"}},
		{"the test terms", func(base, head fstest.MapFS) {
			base["submission/testdata/test-terms.md"] = base[testTermsPath]
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.TermsPath = "submission/testdata/test-terms.md" })}
		}, nil, map[string]string{file: "the terms URL doesn't name a file in terms/ of this repo", card: "is new"}},
		{"signature in uppercase", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			a := signStatement(key, testStatement(publicKey))
			a.Signature = strings.ToUpper(a.Signature)
			head[file] = &fstest.MapFile{Data: a.Encode()}
		}, nil, map[string]string{file: "the signature isn't a low-S DER signature in lowercase hex", card: "is new"}},
		{"high-S signature", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			a := signStatement(key, testStatement(publicKey))
			a.Signature = highS(t, a.Signature)
			head[file] = &fstest.MapFile{Data: a.Encode()}
		}, nil, map[string]string{file: "the signature isn't a low-S DER signature in lowercase hex", card: "is new"}},
		{"dated in the future", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Date = "2099-12-31" })}
		}, nil, map[string]string{file: "Date 2099-12-31 is in the future", card: "is new"}},
		{"not written by the kit", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			data, err := json.Marshal(signStatement(key, testStatement(publicKey)))
			if err != nil {
				t.Fatal(err)
			}
			head[file] = &fstest.MapFile{Data: data}
		}, nil, map[string]string{file: "the file isn't what issuer-kit accept writes", card: "is new"}},
		{"key already listed", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
		}, nil, nil},
		{"key moved to another folder", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			addFund(t, head, "fund-moved", "FUND", issuerKey("fund-1", publicKey))
		}, nil, nil},
		{"key replaced", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-0", oldPublicKey))
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(nil)}
		}, []string{file}, nil},
		{"key replaced without an acceptance", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-0", oldPublicKey))
			addFund(t, head, "fund", "FUND", issuerKey("fund-0", oldPublicKey), issuerKey("fund-1", publicKey))
		}, nil, map[string]string{card: `issuer key "fund-1" is new`}},
		{"an old acceptance stays as it was", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-0", oldPublicKey))
			old := testStatement(oldPublicKey)
			old.Kid = "fund-0"
			base["testnet/fund/terms-2026-12-01-fund-0.json"] = &fstest.MapFile{Data: signStatement(oldKey, old).Encode()}
			head["testnet/fund/terms-2026-12-01-fund-0.json"] = base["testnet/fund/terms-2026-12-01-fund-0.json"]
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(nil)}
		}, []string{file}, nil},
		{"one acceptance for two entries", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			addFund(t, head, "fund2", "FUND2", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Assets = []string{"FUND", "FUND2"} })}
		}, []string{file}, nil},
		{"an entry the acceptance leaves out", func(base, head fstest.MapFS) {
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			addFund(t, head, "fund2", "FUND2", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(nil)}
		}, []string{file}, map[string]string{"testnet/fund2/info.json": `issuer key "fund-1" is new on this entry, so the PR needs a terms acceptance signed with it that lists "FUND2"`}},
		{"a merged acceptance changed", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = &fstest.MapFile{Data: signed(func(s *Statement) { s.Title = "CEO" })}
		}, nil, map[string]string{file: "a terms acceptance stays as it was merged"}},
		{"a merged acceptance removed", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
		}, nil, map[string]string{file: "a terms acceptance stays in the repo after its merge"}},
		{"a merged acceptance moved with its entry", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund-moved", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/fund-moved/terms-2026-12-01-fund-1.json"] = base[file]
		}, nil, nil},
		{"a merged statement accepts nothing again", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-0", oldPublicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund-moved", "FUND", issuerKey("fund-1", publicKey))
			head["testnet/fund-moved/terms-2026-12-01-fund-1.json"] = base[file]
		}, nil, map[string]string{"testnet/fund-moved/info.json": `issuer key "fund-1" is new on this entry`}},
		{"a version an issuer accepted changed", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = base[file]
			head[testTermsPath] = &fstest.MapFile{Data: append(bytes.Clone(base[testTermsPath].Data), "One more line.\n"...)}
		}, nil, map[string]string{testTermsPath: "an issuer accepted this version of the terms, so a new version needs a new file"}},
		{"a version an issuer accepted removed", func(base, head fstest.MapFS) {
			addFund(t, base, "fund", "FUND", issuerKey("fund-1", publicKey))
			base[file] = &fstest.MapFile{Data: signed(nil)}
			addFund(t, head, "fund", "FUND", issuerKey("fund-1", publicKey))
			head[file] = base[file]
			delete(head, testTermsPath)
		}, nil, map[string]string{testTermsPath: "an issuer accepted this version of the terms"}},
		{"a version nobody accepted yet changed", func(base, head fstest.MapFS) {
			head[testTermsPath] = &fstest.MapFile{Data: append(bytes.Clone(base[testTermsPath].Data), "One more line.\n"...)}
		}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := termsBase(t)
			head := clone(base)
			tc.setup(base, head)
			accepted, problems, err := CheckTerms(head, base)
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, f := range accepted {
				paths = append(paths, f.Path)
			}
			if !reflect.DeepEqual(paths, tc.accepted) {
				t.Errorf("accepted %v", accepted)
			}
			if len(problems) != len(tc.problems) {
				t.Errorf("problems %v", problems)
			}
			for path, want := range tc.problems {
				if !hasFinding(problems, path, want) {
					t.Errorf("no %q for %s in %v", want, path, problems)
				}
			}
		})
	}
}

func TestClassifiesTermsAcceptances(t *testing.T) {
	base := baseRepo(t)
	base["testnet/beth/terms-2026-11-01-beth-1.json"] = &fstest.MapFile{Data: []byte("{}")}
	head := clone(base)
	big := bytes.Repeat([]byte(" "), maxAcceptanceBytes+1)
	head["testnet/beth/terms-2026-12-01-beth-1.json"] = &fstest.MapFile{Data: []byte("{}")}
	head["testnet/beth/terms-2026-11-01-beth-1.json"] = &fstest.MapFile{Data: big}
	head["testnet/beth/terms-big.json"] = &fstest.MapFile{Data: big}
	head["testnet/beth/acceptance.json"] = &fstest.MapFile{Data: []byte("{}")}
	head["testnet/beth/assets/terms-2026-12-01-beth-1.json"] = &fstest.MapFile{Data: []byte("{}")}
	report, err := Check(head, base)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"testnet/beth/terms-2026-11-01-beth-1.json":        "a terms acceptance is at most 16 KiB",
		"testnet/beth/terms-big.json":                      "a terms acceptance is at most 16 KiB",
		"testnet/beth/acceptance.json":                     "not an info.json or its logo",
		"testnet/beth/assets/terms-2026-12-01-beth-1.json": "not an info.json or its logo",
	} {
		if !hasFinding(report.Errors, path, want) {
			t.Errorf("no %q for %s in %v", want, path, report.Errors)
		}
	}
	if len(report.Errors) != 4 {
		t.Errorf("want only those four errors, got %v", report.Errors)
	}
}
