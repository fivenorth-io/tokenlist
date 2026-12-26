package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/fivenorth-io/tokenlist/submission"
)

func TestRunWritesSummaryAndFailsOnErrors(t *testing.T) {
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	summary := filepath.Join(t.TempDir(), "summary.md")
	if err := run(repo, repo, summary, false); err != nil {
		t.Fatalf("current repository: %v", err)
	}
	data, err := os.ReadFile(summary)
	if err != nil || !strings.Contains(string(data), "0 errors") {
		t.Fatalf("summary %q: %v", data, err)
	}

	head := t.TempDir()
	copyTree(t, repo, head)
	stray := filepath.Join(head, "testnet", "zz_probe_test.go")
	if err := os.WriteFile(stray, []byte("package probe"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = run(head, repo, summary, false)
	if err == nil || !regexp.MustCompile(`^1 error in \d+ entries$`).MatchString(err.Error()) {
		t.Fatalf("want one error, got %v", err)
	}
	data, _ = os.ReadFile(summary)
	if !strings.Contains(string(data), "testnet/zz_probe_test.go") {
		t.Fatalf("summary misses the stray file:\n%s", data)
	}
}

func TestRunWithoutBaseOrSummary(t *testing.T) {
	if err := run("../..", "", "", false); err != nil {
		t.Fatal(err)
	}
}

func TestRunForAFork(t *testing.T) {
	head, base := t.TempDir(), t.TempDir()
	copyTree(t, "../../mainnet/usdcx", filepath.Join(head, "mainnet", "usdcx"))
	copyTree(t, "../../mainnet/usdcx", filepath.Join(base, "mainnet", "usdcx"))
	card := filepath.Join(base, "mainnet", "usdcx", "info.json")
	data, err := os.ReadFile(card)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(card, bytes.Replace(data, []byte(`"listed": true`), []byte(`"listed": false`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(head, base, "", false); err != nil {
		t.Fatalf("from our own branch: %v", err)
	}
	if err := run(head, base, "", true); err == nil || err.Error() != "1 error in 1 entries" {
		t.Fatalf("a fork listed the token: %v", err)
	}
	if err := run(head, head, "", true); err != nil {
		t.Fatalf("a fork left the flags alone: %v", err)
	}
	if err := run(head, "", "", true); err == nil || err.Error() != "-fork needs -base" {
		t.Fatalf("without a base: %v", err)
	}
}

func TestRunWantsATermsAcceptanceForANewKey(t *testing.T) {
	head, base := t.TempDir(), t.TempDir()
	for _, root := range []string{head, base} {
		copyTree(t, "../../mainnet/usdcx", filepath.Join(root, "mainnet", "usdcx"))
		copyTree(t, "../../submission/testdata", filepath.Join(root, "terms"))
	}
	name := filepath.Join(head, "mainnet", "usdcx", "info.json")
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var card map[string]any
	if err := json.Unmarshal(data, &card); err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{1}, 32))
	publicKey := "3056301006072a8648ce3d020106052b8104000a034200" + hex.EncodeToString(key.PubKey().SerializeUncompressed())
	card["website"] = "https://example.com"
	card["issuerKeys"] = []any{map[string]any{"kid": "usdcx-1", "publicKey": publicKey}}
	if data, err = json.Marshal(card); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}

	summary := filepath.Join(t.TempDir(), "summary.md")
	for _, fork := range []bool{false, true} {
		if err := run(head, base, summary, fork); err == nil || err.Error() != "1 error in 1 entries" {
			t.Fatalf("no acceptance, fork %v: %v", fork, err)
		}
	}
	if data, _ = os.ReadFile(summary); !strings.Contains(string(data), "needs a terms acceptance") {
		t.Fatalf("summary misses the acceptance:\n%s", data)
	}
	if err := run(head, "", "", false); err != nil {
		t.Fatalf("without a base: %v", err)
	}

	s := submission.Statement{LegalName: "Fund Ltd", TermsVersion: "2026-12-01", TermsPath: "terms/test-terms.md", Assets: []string{card["assetKey"].(string)},
		PublicKey: publicKey, Kid: "usdcx-1", Network: "mainnet", AdminParty: card["adminParty"].(string), Signer: "Jane Doe", Title: "Director",
		Email: "nav@example.com", Date: "2026-12-19"}
	digest := s.Digest()
	a := submission.Acceptance{Statement: s.Lines(), Signature: hex.EncodeToString(ecdsa.Sign(key, digest[:]).Serialize())}
	if err := os.WriteFile(filepath.Join(filepath.Dir(name), s.FileName()), a.Encode(), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, fork := range []bool{false, true} {
		if err := run(head, base, "", fork); err != nil {
			t.Fatalf("signed, fork %v: %v", fork, err)
		}
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, name)
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}
