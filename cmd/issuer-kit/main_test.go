package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/fivenorth-io/tokenlist/submission"
	"github.com/fivenorth-io/tokenlist/validator"
)

const (
	admin    = "usty-issuer::1220aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	otherKey = "3056301006072a8648ce3d020106052b8104000a034200041c05f66cb995dcfb3742bc22dcd7f48d2c8cdbb1314fc8a6eec55120708ac667651e2db08cc4924d42e99cdf9d1544c86b30b13a31e1c824dce2c7af9f58e12d"
)

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func writeCard(t *testing.T, keys, sources []any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"schemaVersion": 1, "network": "mainnet", "assetKey": "USTY",
		"adminParty": admin, "instrumentId": "USTY",
		"issuerName": "Issuer", "name": "USTY", "symbol": "USTY", "decimals": 10,
		"logo": "logo.png", "website": "https://example.com", "registryUrl": "https://example.com/registry",
		"wallet": map[string]any{"enabled": true, "visibleByDefault": false},
		"data":   map[string]any{"listed": true}, "issuerKeys": keys,
		"pricing": map[string]any{"type": "direct", "sources": sources},
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := validator.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate("mainnet/usty/info.json", data); err != nil {
		t.Fatal(err)
	}
	return writeFile(t, data)
}

func issuerKey(kid, publicKey string) map[string]any {
	return map[string]any{"kid": kid, "publicKey": publicKey}
}

func issuerSource(kind string) map[string]any {
	return map[string]any{"provider": "issuer", "providerAssetId": "mainnet:usty-nav", "kind": kind}
}

func TestKeyWritesANewPrivateFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "usty-1.pem")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"key", "-out", name}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(name)
	if err != nil {
		t.Fatal(err)
	}
	if want := publicKey(key) + "\n"; stdout.String() != want {
		t.Errorf("printed %q, want %q", stdout.String(), want)
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm() != 0o600 || stderr.Len() > 0) {
		t.Errorf("mode %v, stderr %q", info.Mode(), stderr.String())
	}
	stdout.Reset()
	if err := run([]string{"key", "-out", name}, &stdout, io.Discard); err == nil || stdout.Len() > 0 {
		t.Errorf("second run: %v, printed %q", err, stdout.String())
	}
	if again, err := readKey(name); err != nil || publicKey(again) != publicKey(key) {
		t.Errorf("the key changed: %v", err)
	}
	if err := run([]string{"key", "-out", strings.TrimSuffix(name, ".pem")}, &stdout, io.Discard); err == nil || stdout.Len() > 0 {
		t.Errorf("a file git doesn't ignore: %v, printed %q", err, stdout.String())
	}
}

func TestReadKeyRefusesOtherFiles(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, 32)
	order, err := hex.DecodeString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"empty": nil, "hex": []byte(hex.EncodeToString(secret))}
	for name, key := range map[string]ecPrivateKey{
		"P-256":       {Version: 1, PrivateKey: secret, Curve: asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}},
		"no curve":    {Version: 1, PrivateKey: secret},
		"31 bytes":    {Version: 1, PrivateKey: secret[1:], Curve: secp256k1OID},
		"zero":        {Version: 1, PrivateKey: make([]byte, 32), Curve: secp256k1OID},
		"curve order": {Version: 1, PrivateKey: order, Curve: secp256k1OID},
	} {
		der, err := asn1.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		files[name+", cut"] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der[:len(der)/2]})
	}
	for name, data := range files {
		if _, err := readKey(writeFile(t, data)); err == nil || !strings.HasSuffix(err.Error(), "isn't a private key made by issuer-kit key") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := readKey(string(data)); err == nil || len(data) > 0 && strings.Contains(err.Error(), string(data)) {
			t.Errorf("%s given as text: %v", name, err)
		}
	}
}

func TestNAVPoint(t *testing.T) {
	c := card{Network: "devnet", AdminParty: admin, InstrumentID: "USTY", feedID: "devnet:usty-nav"}
	now := time.Date(2026, 11, 19, 16, 5, 0, 999_999, time.UTC)
	p, err := navPoint(c, "1.0250", "USD", "2026-11-19T17:00:00+01:00", "2026-11-20T18:00:00Z", now)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", p.rootHash()); got != "6ec609cff0ac6ae86d06c065e37989554c23161fdbf1a16729ee0feef3a33d68" {
		t.Errorf("root hash = %s", got)
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"publishedAt":"2026-11-19T16:05:00Z","expiresAt":"2026-11-20T18:00:00Z","schemaVersion":"loopdata-nav-1","values":{` +
		`"asOf":{"tag":"AVTime","value":"2026-11-19T16:00:00Z"},"currency":{"tag":"AVText","value":"USD"},` +
		`"feedId":{"tag":"AVText","value":"devnet:usty-nav"},"instrumentAdmin":{"tag":"AVText","value":"` + admin + `"},` +
		`"instrumentId":{"tag":"AVText","value":"USTY"},"nav":{"tag":"AVDecimal","value":"1.025"},` +
		`"network":{"tag":"AVText","value":"devnet"}}}`; string(got) != want {
		t.Errorf("data point = %s", got)
	}
}

func TestNAVPointRefusesBadValues(t *testing.T) {
	const asOf, expiresAt = "2026-12-16T16:00:00.123Z", "2026-12-17T18:00:00Z"
	now := time.Date(2026, 12, 16, 16, 5, 0, 0, time.UTC)
	type values struct{ nav, currency, asOf, expiresAt string }
	bad := []values{{"1", "USD", asOf, "2026-12-16T16:05:00Z"}}
	for _, nav := range []string{"0", "0.00", "-1", "+1", "1e3", "1,025", ".5", "1.", "1.2.3", " 1", "NaN", "1" + strings.Repeat("0", 28), "0.00000000001"} {
		bad = append(bad, values{nav, "USD", asOf, expiresAt})
	}
	for _, currency := range []string{"US D", "€", strings.Repeat("A", 17)} {
		bad = append(bad, values{"1", currency, asOf, expiresAt})
	}
	for _, at := range []string{"2026-12-16", "2026-12-16T16:00:00", "2026-12-16 16:00:00Z", "2026-12-16T16:00:00.1234Z", "1797436800"} {
		bad = append(bad, values{"1", "USD", at, expiresAt}, values{"1", "USD", asOf, at})
	}
	for _, v := range bad {
		if p, err := navPoint(card{}, v.nav, v.currency, v.asOf, v.expiresAt, now); err == nil {
			t.Errorf("%+v: accepted as %+v", v, p)
		}
	}
	for nav, want := range map[string]string{
		"12": "12.0", "007.50": "7.5", "0.0000000001": "0.0000000001",
		strings.Repeat("9", 28) + ".9999999999000": strings.Repeat("9", 28) + ".9999999999",
	} {
		p, err := navPoint(card{}, nav, "USD", asOf, expiresAt, now)
		if err != nil || p.Values["nav"].Value != want {
			t.Errorf("%s: %q, %v", nav, p.Values["nav"].Value, err)
		}
	}
}

func TestSignUsesTheCardsKeyAndFeed(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "usty-2.pem")
	var public, stdout, stderr bytes.Buffer
	if err := run([]string{"key", "-out", keyFile}, &public, io.Discard); err != nil {
		t.Fatal(err)
	}
	spki := strings.TrimSpace(public.String())
	cardFile := writeCard(t, []any{issuerKey("usty-1", otherKey), issuerKey("usty-2", spki)}, []any{issuerSource("nav")})
	start := time.Now().Truncate(time.Millisecond)
	const nav, currency, asOf = "1.0250", "USD", "2026-12-16T16:00:00Z"
	expiresAt := start.Add(time.Hour).Format(time.RFC3339)
	if err := run([]string{"sign", "-key", keyFile, "-card", cardFile, "-nav", nav, "-currency", currency, "-as-of", asOf, "-expires-at", expiresAt}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Kid, Signature string
		DataPoint      struct {
			PublishedAt time.Time
			Values      map[string]value
		} `json:"data_point"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if at := body.DataPoint.PublishedAt; at.Before(start) || at.After(time.Now()) {
		t.Errorf("publishedAt = %v", at)
	}
	if network := body.DataPoint.Values["network"].Value; network != "mainnet" {
		t.Errorf("network = %q", network)
	}
	c := card{Network: "mainnet", AdminParty: admin, InstrumentID: "USTY", feedID: "mainnet:usty-nav"}
	p, err := navPoint(c, nav, currency, asOf, expiresAt, body.DataPoint.PublishedAt)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(signedPrice{Kid: "usty-2", Signature: body.Signature, DataPoint: p}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if stdout.String() != string(want)+"\n" {
		t.Errorf("printed %s", stdout.String())
	}
	root := p.rootHash()
	if want := fmt.Sprintf("root hash %x\n", root); stderr.String() != want {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
	digest := sha256.Sum256(root[:])
	der, err := hex.DecodeString(body.Signature)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := ecdsa.ParseDERSignature(der)
	if err != nil {
		t.Fatal(err)
	}
	point, err := hex.DecodeString(spki[46:])
	if err != nil {
		t.Fatal(err)
	}
	key, err := secp256k1.ParsePubKey(point)
	if err != nil {
		t.Fatal(err)
	}
	if !signature.Verify(digest[:], key) {
		t.Error("the signature doesn't verify")
	}
}

func TestReadCard(t *testing.T) {
	const ours = "3056301006072a8648ce3d020106052b8104000a0342000479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	gecko := map[string]any{"provider": "coingecko", "providerAssetId": "usty", "kind": "nav"}
	withCodec := func(key map[string]any, codec string) map[string]any {
		key["codec"] = codec
		return key
	}
	for _, tc := range []struct {
		name          string
		keys, sources []any
		wantErr       string
	}{
		{"two nav sources", []any{issuerKey("usty-2", ours)}, []any{issuerSource("nav"), gecko}, ""},
		{"codec v2", []any{withCodec(issuerKey("usty-2", ours), validator.CodecV2)}, []any{issuerSource("nav")}, ""},
		{"another key on codec v3", []any{issuerKey("usty-2", ours), withCodec(issuerKey("usty-1", otherKey), validator.CodecV3)}, []any{issuerSource("nav")}, ""},
		{"codec v3", []any{issuerKey("usty-1", otherKey), withCodec(issuerKey("usty-2", ours), validator.CodecV3)}, []any{issuerSource("nav")},
			`lists the key "usty-2" with codec "v3-datapoint-hash"; issuer-kit signs only under v2-datapoint-hash`},
		{"another key", []any{issuerKey("usty-1", otherKey)}, []any{issuerSource("nav")}, "has no issuerKeys entry for the publicKey " + ours},
		{"issuer reference", []any{issuerKey("usty-2", ours)}, []any{issuerSource("issuer_reference")}, "has no issuer source of kind nav"},
		{"no issuer source", []any{issuerKey("usty-2", ours)}, []any{gecko}, "has no issuer source of kind nav"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := readCard(writeCard(t, tc.keys, tc.sources), ours)
			if tc.wantErr != "" {
				if err == nil || !strings.HasSuffix(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %s", err, tc.wantErr)
				}
				return
			}
			if err != nil || c.kid != "usty-2" || c.feedID != "mainnet:usty-nav" {
				t.Fatalf("kid %q, feed %q, %v", c.kid, c.feedID, err)
			}
		})
	}
	t.Run("a codec the schema doesn't list", func(t *testing.T) {
		for _, codec := range []string{"v4-datapoint-hash", "V2-DATAPOINT-HASH", "v2-datapoint-hash "} {
			data, err := json.Marshal(map[string]any{
				"issuerKeys": []any{withCodec(issuerKey("usty-2", ours), codec)},
				"pricing":    map[string]any{"sources": []any{issuerSource("nav")}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readCard(writeFile(t, data), ours); err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("with codec %q; issuer-kit signs only under v2-datapoint-hash", codec)) {
				t.Errorf("%q: error = %v", codec, err)
			}
		}
	})
}

func TestPost(t *testing.T) {
	const body = "{\n  \"kid\": \"usty-1\"\n}\n"
	var code int
	var answer string
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type")+" "+string(data))
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(code)
		io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	args := func(body string) []string {
		return []string{"post", "-url", server.URL + "/v1/prices", "-body", writeFile(t, []byte(body))}
	}
	for _, tc := range []struct {
		code    int
		answer  string
		wantErr string
	}{
		{200, `{"status":"accepted"}`, ""},
		{202, `{"status":"pending"}`, ""},
		{200, `{"status":"outdated"}`, ""},
		{200, `{"status":"duplicate"}`, ""},
		{422, `{"status":"rejected","reason":"stale"}`, "the intake answered 422 Unprocessable Entity"},
		{503, `{"status":"unavailable"}`, "the intake answered 503 Service Unavailable"},
		{503, `{"status":"unavailable","reason":"paused"}`, "the intake answered 503 Service Unavailable"},
		{307, `{"status":"accepted"}`, "the intake answered 307 Temporary Redirect"},
		{200, `<html></html>`, "didn't answer like an intake"},
		{200, `{"status":"ok"}`, "didn't answer like an intake"},
	} {
		code, answer, got = tc.code, tc.answer+"\n", nil
		var stdout bytes.Buffer
		err := run(args(body), &stdout, io.Discard)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.HasSuffix(err.Error(), tc.wantErr)) {
			t.Errorf("%d %s: error = %v, want %q", tc.code, tc.answer, err, tc.wantErr)
		}
		if stdout.String() != answer {
			t.Errorf("%d %s: printed %q", tc.code, tc.answer, stdout.String())
		}
		if want := "POST /v1/prices application/json " + body; len(got) != 1 || got[0] != want {
			t.Errorf("%d %s: the server got %q", tc.code, tc.answer, got)
		}
	}
	got = nil
	for _, body := range []string{"", "\xff\xfe{\x00}\x00", `{"kid": "usty-1"`} {
		if err := run(args(body), io.Discard, io.Discard); err == nil || len(got) > 0 {
			t.Errorf("%q: %v, the server got %q", body, err, got)
		}
	}
}

func TestRunNeedsACommandAndItsFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "usage:"},
		{[]string{"pay"}, "usage:"},
		{[]string{"key"}, "issuer-kit key needs -out"},
		{[]string{"key", "-out", "", "extra"}, `unexpected argument "extra"`},
		{[]string{"sign", "-nav", "1"}, "issuer-kit sign needs -as-of, -card, -currency, -expires-at, -key"},
		{[]string{"post", "-url", "http://127.0.0.1"}, "issuer-kit post needs -body"},
		{[]string{"accept", "-key", "usty-1.pem"}, "issuer-kit accept needs -card, -email, -legal-name, -signer, -terms, -title"},
	} {
		if err := run(tc.args, io.Discard, io.Discard); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}

func writeCheckoutCard(t *testing.T, root, folder, assetKey string, keys []any) string {
	t.Helper()
	m := map[string]any{
		"schemaVersion": 1, "network": "mainnet", "assetKey": assetKey,
		"adminParty": admin, "instrumentId": assetKey,
		"issuerName": "Issuer", "name": assetKey, "symbol": assetKey, "decimals": 10,
		"logo": "logo.png", "website": "https://www.example.com/" + folder, "registryUrl": "https://example.com/registry",
		"wallet": map[string]any{"enabled": true, "visibleByDefault": false},
		"data":   map[string]any{"listed": true}, "pricing": map[string]any{"type": "none"},
	}
	if keys != nil {
		m["issuerKeys"] = keys
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "mainnet", folder, "info.json")
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return name
}

func writeTerms(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../submission/testdata/test-terms.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAcceptWritesASignedStatement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "checkout[1]")
	keyFile := filepath.Join(t.TempDir(), "usty-1.pem")
	var public bytes.Buffer
	if err := run([]string{"key", "-out", keyFile}, &public, io.Discard); err != nil {
		t.Fatal(err)
	}
	spki := strings.TrimSpace(public.String())
	cardFile := writeCheckoutCard(t, root, "usty", "USTY", []any{issuerKey("usty-1", spki)})
	writeCheckoutCard(t, root, "ustb", "USTB", []any{issuerKey("usty-1", spki)})
	writeCheckoutCard(t, root, "ustc", "USTC", nil)
	terms := writeTerms(t, filepath.Join(root, "terms", "test-terms.md"))
	args := []string{"accept", "-key", keyFile, "-card", cardFile, "-terms", filepath.Join(root, "terms", "test-terms.md"),
		"-legal-name", "USTY Issuer Ltd", "-signer", "Jane Doe", "-title", "Director", "-email", "nav@example.com"}
	before := time.Now().UTC().Format(time.DateOnly)
	var stdout bytes.Buffer
	if err := run(args, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC().Format(time.DateOnly)
	name := filepath.Join(root, "mainnet", "usty", "terms-2026-12-01-usty-1.json")
	if stdout.String() != name+"\n" {
		t.Errorf("printed %q", stdout.String())
	}
	written, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var a submission.Acceptance
	if err := json.Unmarshal(written, &a); err != nil {
		t.Fatal(err)
	}
	s, err := submission.ParseStatement(a.Statement)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Assets, ",") != "USTB,USTY" || s.Kid != "usty-1" || s.PublicKey != spki || s.Network != "mainnet" || s.AdminParty != admin ||
		s.TermsPath != "terms/test-terms.md" || s.TermsVersion != "2026-12-01" || s.Date != before && s.Date != after {
		t.Errorf("statement %+v", s)
	}
	accepted, problems, err := submission.CheckTerms(os.DirFS(root), fstest.MapFS{"terms/test-terms.md": {Data: terms}})
	if err != nil || len(accepted) != 1 || accepted[0].Path != "mainnet/usty/terms-2026-12-01-usty-1.json" || len(problems) != 0 {
		t.Fatalf("accepted %v, problems %v, %v", accepted, problems, err)
	}
	if err := run(args, io.Discard, io.Discard); err == nil {
		t.Error("a second run wrote the statement again")
	}
	if again, err := os.ReadFile(name); err != nil || !bytes.Equal(again, written) {
		t.Errorf("the statement changed: %v", err)
	}
}

func TestAcceptRefuses(t *testing.T) {
	root := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "usty-1.pem")
	var public bytes.Buffer
	if err := run([]string{"key", "-out", keyFile}, &public, io.Discard); err != nil {
		t.Fatal(err)
	}
	spki := strings.TrimSpace(public.String())
	cardFile := writeCheckoutCard(t, root, "usty", "USTY", []any{issuerKey("usty-1", spki)})
	otherCard := writeCheckoutCard(t, root, "ustb", "USTB", []any{issuerKey("ustb-1", otherKey)})
	termsFile := filepath.Join(root, "terms", "test-terms.md")
	writeTerms(t, termsFile)
	outside := filepath.Join(t.TempDir(), "test-terms.md")
	writeTerms(t, outside)
	elsewhere := filepath.Join(root, "docs", "test-terms.md")
	writeTerms(t, elsewhere)
	spaced := filepath.Join(root, "terms", "test terms.md")
	writeTerms(t, spaced)
	draft := filepath.Join(root, "terms", "draft.md")
	if err := os.WriteFile(draft, []byte("# Draft\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loose := writeCard(t, []any{issuerKey("usty-1", spki)}, []any{issuerSource("nav")})
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"email on another domain", []string{"-email", "jane@gmail.com"}, "-email: jane@gmail.com isn't on the domain of https://www.example.com/usty"},
		{"not an email address", []string{"-email", "nav at example.com"}, `Notice email "nav at example.com" isn't an email address`},
		{"title on two lines", []string{"-title", "Director\nTitle: CEO"}, "line 10 has characters that aren't printable"},
		{"terms outside the checkout", []string{"-terms", outside}, "-terms: give a file directly in terms/ of the card's checkout, by its exact name"},
		{"terms outside terms/", []string{"-terms", elsewhere}, "-terms: give a file directly in terms/ of the card's checkout, by its exact name"},
		{"terms in another case", []string{"-terms", filepath.Join(root, "terms", "TEST-TERMS.md")}, "-terms: give a file directly in terms/ of the card's checkout, by its exact name"},
		{"terms name with a space", []string{"-terms", spaced}, "-terms: give a file directly in terms/ of the card's checkout, by its exact name"},
		{"terms without a version", []string{"-terms", draft}, "has no line like Version: 2026-12-19"},
		{"card outside a checkout", []string{"-card", loose}, "expected <network>/<asset>/info.json matching network"},
		{"key not on the card", []string{"-card", otherCard}, "has no issuerKeys entry for the publicKey " + spki},
	} {
		args := append([]string{"accept", "-key", keyFile, "-card", cardFile, "-terms", termsFile,
			"-legal-name", "USTY Issuer Ltd", "-signer", "Jane Doe", "-title", "Director", "-email", "nav@example.com"}, tc.args...)
		if err := run(args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %s", tc.name, err, tc.want)
		}
	}
	if written, _ := filepath.Glob(filepath.Join(root, "mainnet", "*", "terms-*.json")); len(written) > 0 {
		t.Errorf("wrote %v", written)
	}
}
