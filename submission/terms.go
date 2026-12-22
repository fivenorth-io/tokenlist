package submission

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/fivenorth-io/tokenlist/validator"
)

const TermsURL = "https://github.com/fivenorth-io/tokenlist/blob/main/"

// The prefix keeps an acceptance signature from passing for a NAV signature.
const acceptancePrefix = "loop-issuer-terms-acceptance-1\n"

const maxAcceptanceBytes = 16 << 10

type Statement struct {
	LegalName, TermsVersion, TermsPath  string
	Assets                              []string
	PublicKey, Kid, Network, AdminParty string
	Signer, Title, Email, Date          string
}

type Acceptance struct {
	Statement []string `json:"statement"`
	Signature string   `json:"signature"`
}

var (
	statementLabels = []string{"Issuer legal name: ", "Digital Asset(s): ", "Issuer Key (public key): ", "Key ID: ", "Network: ",
		"Admin party: ", "Name of authorized individual: ", "Title: ", "Notice email: ", "Date: "}
	termsPathPattern = regexp.MustCompile(`^terms/[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	assetKeyPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]*$`)
	emailPattern     = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
)

func (s Statement) Lines() []string {
	return append([]string{
		fmt.Sprintf("%s accepts the Loop Issuer Terms, version %s, available at %s%s. The individual named below is authorized to accept them on the Issuer's behalf.",
			s.LegalName, s.TermsVersion, TermsURL, s.TermsPath),
		"",
	}, labeled(s.LegalName, strings.Join(s.Assets, ", "), s.PublicKey, s.Kid, s.Network, s.AdminParty, s.Signer, s.Title, s.Email, s.Date)...)
}

func labeled(values ...string) []string {
	lines := make([]string, len(values))
	for i, v := range values {
		lines[i] = statementLabels[i] + v
	}
	return lines
}

func (s Statement) Digest() [sha256.Size]byte {
	return sha256.Sum256([]byte(acceptancePrefix + strings.Join(s.Lines(), "\n")))
}

func (s Statement) FileName() string {
	return "terms-" + s.TermsVersion + "-" + s.Kid + ".json"
}

func ParseStatement(lines []string) (Statement, error) {
	var s Statement
	if len(lines) != 2+len(statementLabels) || lines[1] != "" {
		return s, errors.New("the statement doesn't have the lines of Exhibit A")
	}
	values := make([]string, len(statementLabels))
	for i, label := range statementLabels {
		value, ok := strings.CutPrefix(lines[i+2], label)
		if !ok {
			return s, fmt.Errorf("line %d doesn't start with %q", i+3, label)
		}
		values[i] = value
	}
	s = Statement{LegalName: values[0], Assets: strings.Split(values[1], ", "), PublicKey: values[2], Kid: values[3], Network: values[4],
		AdminParty: values[5], Signer: values[6], Title: values[7], Email: values[8], Date: values[9]}
	rest, _ := strings.CutPrefix(lines[0], s.LegalName+" accepts the Loop Issuer Terms, version ")
	s.TermsVersion, rest, _ = strings.Cut(rest, ", available at "+TermsURL)
	s.TermsPath, _, _ = strings.Cut(rest, ". The individual named below")
	if !slices.Equal(s.Lines(), lines) {
		return s, errors.New("the statement isn't in the form of Exhibit A")
	}
	for i, line := range lines {
		if !printable(line) && i != 1 {
			return s, fmt.Errorf("line %d has characters that aren't printable", i+1)
		}
	}
	for _, field := range []struct{ name, value string }{{"Issuer legal name", s.LegalName}, {"Name of authorized individual", s.Signer}, {"Title", s.Title}} {
		if field.value != strings.TrimSpace(field.value) || utf8.RuneCountInString(field.value) > 128 || field.value == "" {
			return s, fmt.Errorf("%s %q isn't 1 to 128 characters without spaces at either end", field.name, field.value)
		}
	}
	for _, asset := range s.Assets {
		if len(asset) > 64 || !assetKeyPattern.MatchString(asset) {
			return s, fmt.Errorf("Digital Asset(s) has %q, which isn't an asset key", asset)
		}
	}
	for _, date := range []struct{ name, value string }{{"version", s.TermsVersion}, {"Date", s.Date}} {
		if _, err := time.Parse(time.DateOnly, date.value); err != nil {
			return s, fmt.Errorf("%s %q isn't a date like 2026-12-19", date.name, date.value)
		}
	}
	if s.Date < s.TermsVersion {
		return s, fmt.Errorf("Date %s is before version %s of the terms", s.Date, s.TermsVersion)
	}
	if !ValidTermsPath(s.TermsPath) {
		return s, errors.New("the terms URL doesn't name a file in terms/ of this repo")
	}
	if len(s.Email) > 254 || !emailPattern.MatchString(s.Email) {
		return s, fmt.Errorf("Notice email %q isn't an email address", s.Email)
	}
	return s, nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// EmailOnSite reports whether the email's domain is the website's host, or one is under the other.
func EmailOnSite(email, website string) bool {
	_, domain, _ := strings.Cut(email, "@")
	u, err := url.Parse(website)
	if err != nil || !strings.Contains(domain, ".") {
		return false
	}
	host, domain := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain) || strings.HasSuffix(domain, "."+host)
}

func ValidTermsPath(name string) bool {
	return termsPathPattern.MatchString(name)
}

func TermsVersion(data []byte) (string, error) {
	for _, line := range strings.Split(string(data), "\n") {
		if version, ok := strings.CutPrefix(strings.TrimSpace(line), "Version: "); ok {
			if _, err := time.Parse(time.DateOnly, version); err != nil {
				return "", fmt.Errorf("version %q isn't a date like 2026-12-19", version)
			}
			return version, nil
		}
	}
	return "", errors.New("has no line like Version: 2026-12-19")
}

func (a Acceptance) Encode() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(a)
	return b.Bytes()
}

func acceptanceFile(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) == 3 && networks[parts[0]] && strings.HasPrefix(parts[2], "terms-") && path.Ext(parts[2]) == ".json"
}

type card struct {
	entry   validator.Entry
	website string
}

// CheckTerms wants an acceptance the PR adds for every issuer key it puts on an entry.
func CheckTerms(head, base fs.FS) (accepted, problems []Finding, err error) {
	v, err := validator.New()
	if err != nil {
		return nil, nil, err
	}
	headFiles, err := readFiles(head)
	if err != nil {
		return nil, nil, err
	}
	baseFiles, err := readFiles(base)
	if err != nil {
		return nil, nil, fmt.Errorf("base: %w", err)
	}
	var cards []card
	for _, name := range sortedKeys(headFiles) {
		if path.Base(name) != "info.json" || !networks[topDir(name)] {
			continue
		}
		entry, err := v.Validate(name, headFiles[name].data)
		var doc document
		if err == nil && json.Unmarshal(headFiles[name].data, &doc) == nil {
			cards = append(cards, card{entry, doc.Website})
		}
	}
	listed := map[string]bool{}
	for _, name := range sortedKeys(baseFiles) {
		var doc struct {
			Network      string `json:"network"`
			AdminParty   string `json:"adminParty"`
			InstrumentID string `json:"instrumentId"`
			IssuerKeys   []struct {
				PublicKey string `json:"publicKey"`
			} `json:"issuerKeys"`
		}
		if path.Base(name) != "info.json" || !networks[topDir(name)] || json.Unmarshal(baseFiles[name].data, &doc) != nil {
			continue
		}
		for _, k := range doc.IssuerKeys {
			listed[doc.Network+"\x00"+doc.AdminParty+"\x00"+doc.InstrumentID+"\x00"+k.PublicKey] = true
		}
	}
	inHead := map[string]bool{}
	for name, f := range headFiles {
		if acceptanceFile(name) {
			inHead[string(f.data)] = true
		}
	}
	merged, named := map[string]bool{}, map[string]bool{}
	for _, name := range sortedKeys(baseFiles) {
		if !acceptanceFile(name) {
			continue
		}
		data := baseFiles[name].data
		switch h, kept := headFiles[name]; {
		case kept && !bytes.Equal(h.data, data):
			problems = append(problems, Finding{name, "a terms acceptance stays as it was merged"})
		case !kept && !inHead[string(data)]:
			problems = append(problems, Finding{name, "a terms acceptance stays in the repo after its merge"})
		}
		var a Acceptance
		if json.Unmarshal(data, &a) == nil {
			merged[strings.Join(a.Statement, "\n")] = true
			if s, err := ParseStatement(a.Statement); err == nil {
				named[s.TermsPath] = true
			}
		}
	}
	for _, name := range sortedKeys(baseFiles) {
		if h, kept := headFiles[name]; named[name] && (!kept || !bytes.Equal(h.data, baseFiles[name].data)) {
			problems = append(problems, Finding{name, "an issuer accepted this version of the terms, so a new version needs a new file"})
		}
	}
	var signed []Statement
	for _, name := range sortedKeys(headFiles) {
		if _, existed := baseFiles[name]; existed || !acceptanceFile(name) {
			continue
		}
		var a Acceptance
		if json.Unmarshal(headFiles[name].data, &a) == nil && merged[strings.Join(a.Statement, "\n")] {
			continue
		}
		s, err := checkAcceptance(name, headFiles[name].data, cards, baseFiles)
		if err != nil {
			problems = append(problems, Finding{name, err.Error()})
			continue
		}
		signed = append(signed, s)
		accepted = append(accepted, Finding{name, fmt.Sprintf("%s accepts %s, version %s, for %s with issuer key %q",
			s.LegalName, s.TermsPath, s.TermsVersion, strings.Join(s.Assets, ", "), s.Kid)})
	}
	for _, c := range cards {
		for _, k := range c.entry.IssuerKeys {
			if listed[c.entry.Network+"\x00"+c.entry.AdminParty+"\x00"+c.entry.InstrumentID+"\x00"+k.PublicKey] {
				continue
			}
			if !slices.ContainsFunc(signed, func(s Statement) bool {
				return s.Network == c.entry.Network && s.AdminParty == c.entry.AdminParty && s.PublicKey == k.PublicKey && slices.Contains(s.Assets, c.entry.AssetKey)
			}) {
				problems = append(problems, Finding{c.entry.Path, fmt.Sprintf("issuer key %q is new on this entry, so the PR needs a terms acceptance signed with it that lists %q", k.Kid, c.entry.AssetKey)})
			}
		}
	}
	return accepted, problems, nil
}

func checkAcceptance(name string, data []byte, cards []card, baseFiles map[string]file) (Statement, error) {
	var a Acceptance
	if len(data) > maxAcceptanceBytes {
		return Statement{}, errors.New("a terms acceptance is at most 16 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || !bytes.Equal(a.Encode(), bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))) {
		return Statement{}, errors.New("the file isn't what issuer-kit accept writes")
	}
	s, err := ParseStatement(a.Statement)
	if err != nil {
		return s, err
	}
	var keyCards []card
	for _, c := range cards {
		for _, k := range c.entry.IssuerKeys {
			if c.entry.Network == s.Network && c.entry.AdminParty == s.AdminParty && k.PublicKey == s.PublicKey {
				if k.Kid != s.Kid {
					return s, fmt.Errorf("%s lists the key as %q, not %q", c.entry.Path, k.Kid, s.Kid)
				}
				keyCards = append(keyCards, c)
			}
		}
	}
	var dirs []string
	for _, asset := range s.Assets {
		i := slices.IndexFunc(keyCards, func(c card) bool { return c.entry.AssetKey == asset })
		if i < 0 {
			return s, fmt.Errorf("%q isn't an entry of this admin party in %s that lists issuer key %q", asset, s.Network, s.Kid)
		}
		if !EmailOnSite(s.Email, keyCards[i].website) {
			return s, fmt.Errorf("Notice email %q isn't on the domain of %s's website", s.Email, asset)
		}
		dirs = append(dirs, path.Dir(keyCards[i].entry.Path))
	}
	if path.Base(name) != s.FileName() || !slices.Contains(dirs, path.Dir(name)) {
		return s, fmt.Errorf("the statement belongs next to the entry of an asset it lists, such as %s/%s", dirs[0], s.FileName())
	}
	if s.Date > time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly) {
		return s, fmt.Errorf("Date %s is in the future", s.Date)
	}
	terms, ok := baseFiles[s.TermsPath]
	if !ok {
		return s, fmt.Errorf("the base branch has no terms file %s", s.TermsPath)
	}
	if version, err := TermsVersion(terms.data); err != nil || version != s.TermsVersion {
		return s, fmt.Errorf("%s isn't version %s of the terms", s.TermsPath, s.TermsVersion)
	}
	return s, verifyAcceptance(s, a.Signature)
}

func verifyAcceptance(s Statement, signature string) error {
	der, err := hex.DecodeString(signature)
	if err != nil {
		return errors.New("the signature isn't hex")
	}
	sig, err := ecdsa.ParseDERSignature(der)
	if err != nil || hex.EncodeToString(sig.Serialize()) != signature {
		return errors.New("the signature isn't a low-S DER signature in lowercase hex, as issuer-kit writes it")
	}
	spki, err := hex.DecodeString(s.PublicKey)
	if err != nil || len(spki) != 23+65 {
		return fmt.Errorf("issuer key %q isn't an uncompressed secp256k1 key", s.Kid)
	}
	key, err := secp256k1.ParsePubKey(spki[23:])
	if err != nil {
		return err
	}
	digest := s.Digest()
	if !sig.Verify(digest[:], key) {
		return fmt.Errorf("the signature doesn't verify with issuer key %q", s.Kid)
	}
	return nil
}
