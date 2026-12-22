package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/fivenorth-io/tokenlist/submission"
	"github.com/fivenorth-io/tokenlist/validator"
)

const usage = `usage:
  issuer-kit key -out <file.pem>
  issuer-kit sign -key <file> -card <info.json> -nav <value> -currency <code> -as-of <time> -expires-at <time>
  issuer-kit post -url <url> -body <file>
  issuer-kit accept -key <file> -card <info.json> -terms <file> -legal-name <name> -signer <name> -title <title> -email <address>`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("issuer-kit "+args[0], flag.ExitOnError)
	switch args[0] {
	case "key":
		out := fs.String("out", "", "new .pem file for the private key")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return makeKey(*out, stdout, stderr)
	case "sign":
		keyFile := fs.String("key", "", "file with the private key")
		cardFile := fs.String("card", "", "the entry's info.json")
		nav := fs.String("nav", "", "the NAV, such as 1.0250")
		currency := fs.String("currency", "", "currency of the NAV, such as USD")
		asOf := fs.String("as-of", "", "time the NAV is for, such as 2026-12-16T16:00:00Z")
		expiresAt := fs.String("expires-at", "", "time Loop Data starts to show the NAV as stale")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		key, err := readKey(*keyFile)
		if err != nil {
			return err
		}
		c, err := readCard(*cardFile, publicKey(key))
		if err != nil {
			return err
		}
		point, err := navPoint(c, *nav, *currency, *asOf, *expiresAt, time.Now())
		if err != nil {
			return err
		}
		root := point.rootHash()
		fmt.Fprintf(stderr, "root hash %x\n", root)
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(signedPrice{Kid: c.kid, Signature: sign(key, root), DataPoint: point})
	case "post":
		url := fs.String("url", "", "address of the intake, ending in /v1/prices")
		body := fs.String("body", "", "file with the output of sign")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return post(*url, *body, stdout)
	case "accept":
		keyFile := fs.String("key", "", "file with the private key")
		cardFile := fs.String("card", "", "the entry's info.json in this checkout")
		termsFile := fs.String("terms", "", "the version of the Issuer Terms you accept, a file directly in terms/ of this checkout")
		var s submission.Statement
		fs.StringVar(&s.LegalName, "legal-name", "", "the issuer's legal name")
		fs.StringVar(&s.Signer, "signer", "", "name of the individual who accepts for the issuer")
		fs.StringVar(&s.Title, "title", "", "the signer's title")
		fs.StringVar(&s.Email, "email", "", "role address for Loop's notices, on the domain of the entry's website")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		key, err := readKey(*keyFile)
		if err != nil {
			return err
		}
		name, err := accept(key, *cardFile, *termsFile, s, time.Now())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, name)
		return err
	}
	return errors.New(usage)
}

func parse(fs *flag.FlagSet, args []string) error {
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	var missing []string
	fs.VisitAll(func(f *flag.Flag) {
		if f.Value.String() == "" {
			missing = append(missing, "-"+f.Name)
		}
	})
	if len(missing) > 0 {
		return fmt.Errorf("%s needs %s\n%s", fs.Name(), strings.Join(missing, ", "), usage)
	}
	return nil
}

var secp256k1OID = asn1.ObjectIdentifier{1, 3, 132, 0, 10}

type ecPrivateKey struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func makeKey(name string, stdout, stderr io.Writer) error {
	if !strings.HasSuffix(name, ".pem") {
		return errors.New("-out: the name has to end in .pem, which git ignores in this repo")
	}
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return err
	}
	point := key.PubKey().SerializeUncompressed()
	der, err := asn1.Marshal(ecPrivateKey{1, key.Serialize(), secp256k1OID, asn1.BitString{Bytes: point, BitLength: 8 * len(point)}})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return err
	}
	if info, err := os.Stat(name); err != nil || info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(stderr, "this file system doesn't make %s private, so keep it in a folder only you can open\n", name)
	}
	_, err = fmt.Fprintln(stdout, publicKey(key))
	return err
}

func readKey(name string) (*secp256k1.PrivateKey, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("-key: %w", errors.Unwrap(err))
	}
	var parsed ecPrivateKey
	var scalar secp256k1.ModNScalar
	if block, _ := pem.Decode(data); block != nil {
		_, err = asn1.Unmarshal(block.Bytes, &parsed)
	}
	if err != nil || !parsed.Curve.Equal(secp256k1OID) || len(parsed.PrivateKey) != secp256k1.PrivKeyBytesLen ||
		scalar.SetByteSlice(parsed.PrivateKey) || scalar.IsZero() {
		return nil, errors.New("-key: the file isn't a private key made by issuer-kit key")
	}
	return secp256k1.NewPrivateKey(&scalar), nil
}

func publicKey(key *secp256k1.PrivateKey) string {
	const spkiHeader = "3056301006072a8648ce3d020106052b8104000a034200"
	return spkiHeader + hex.EncodeToString(key.PubKey().SerializeUncompressed())
}

func sign(key *secp256k1.PrivateKey, root [sha256.Size]byte) string {
	digest := sha256.Sum256(root[:])
	return hex.EncodeToString(ecdsa.Sign(key, digest[:]).Serialize())
}

type card struct {
	Network      string `json:"network"`
	AdminParty   string `json:"adminParty"`
	InstrumentID string `json:"instrumentId"`
	IssuerKeys   []struct {
		Kid       string `json:"kid"`
		PublicKey string `json:"publicKey"`
		Codec     string `json:"codec"`
	} `json:"issuerKeys"`
	Pricing struct {
		Sources []struct {
			Provider        string `json:"provider"`
			ProviderAssetID string `json:"providerAssetId"`
			Kind            string `json:"kind"`
		} `json:"sources"`
	} `json:"pricing"`
	kid, feedID string
}

func readCard(name, publicKey string) (card, error) {
	var c card
	data, err := os.ReadFile(name)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("%s: %w", name, err)
	}
	var codec string
	for _, k := range c.IssuerKeys {
		if k.PublicKey == publicKey {
			c.kid, codec = k.Kid, k.Codec
		}
	}
	for _, s := range c.Pricing.Sources {
		if s.Provider == "issuer" && s.Kind == "nav" {
			c.feedID = s.ProviderAssetID
		}
	}
	switch {
	case c.kid == "":
		return c, fmt.Errorf("%s has no issuerKeys entry for the publicKey %s", name, publicKey)
	case codec != "" && codec != validator.CodecV2:
		return c, fmt.Errorf("%s lists the key %q with codec %q; issuer-kit signs only under %s", name, c.kid, codec, validator.CodecV2)
	case c.feedID == "":
		return c, fmt.Errorf("%s has no issuer source of kind nav", name)
	}
	return c, nil
}

type signedPrice struct {
	Kid       string    `json:"kid"`
	Signature string    `json:"signature"`
	DataPoint dataPoint `json:"data_point"`
}

type dataPoint struct {
	PublishedAt   time.Time        `json:"publishedAt"`
	ExpiresAt     time.Time        `json:"expiresAt"`
	SchemaVersion string           `json:"schemaVersion"`
	Values        map[string]value `json:"values"`
}

type value struct {
	Tag   string `json:"tag"`
	Value string `json:"value"`
	hash  string
}

var (
	currencyCode = regexp.MustCompile(`^[A-Za-z0-9]{1,16}$`)
	plainDecimal = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

func navPoint(c card, nav, currency, asOf, expiresAt string, now time.Time) (dataPoint, error) {
	var p dataPoint
	amount, err := damlDecimal(nav)
	if err != nil {
		return p, fmt.Errorf("-nav: %w", err)
	}
	if !currencyCode.MatchString(currency) {
		return p, fmt.Errorf("-currency: %q isn't 1 to 16 letters or digits", currency)
	}
	valued, err := parseTime(asOf)
	if err != nil {
		return p, fmt.Errorf("-as-of: %w", err)
	}
	expires, err := parseTime(expiresAt)
	if err != nil {
		return p, fmt.Errorf("-expires-at: %w", err)
	}
	if !expires.After(now) {
		return p, fmt.Errorf("-expires-at: %s has passed", expiresAt)
	}
	text := func(s string) value { return value{"AVText", s, hash("text|1|" + hash(s))} }
	return dataPoint{
		PublishedAt:   now.UTC().Truncate(time.Millisecond),
		ExpiresAt:     expires,
		SchemaVersion: "loopdata-nav-1",
		Values: map[string]value{
			"feedId":          text(c.feedID),
			"network":         text(c.Network),
			"instrumentAdmin": text(c.AdminParty),
			"instrumentId":    text(c.InstrumentID),
			"nav":             {"AVDecimal", amount, hash("decimal|1|" + hash(amount))},
			"currency":        text(currency),
			"asOf":            {"AVTime", valued.Format(time.RFC3339Nano), hash("time|1|" + hashTime(valued))},
		},
	}, nil
}

func damlDecimal(s string) (string, error) {
	whole, fraction, _ := strings.Cut(s, ".")
	whole, fraction = strings.TrimLeft(whole, "0"), strings.TrimRight(fraction, "0")
	if !plainDecimal.MatchString(s) || whole+fraction == "" || len(whole) > 28 || len(fraction) > 10 {
		return "", fmt.Errorf("%q isn't a plain decimal above zero, with up to 28 digits before the point and 10 after it", s)
	}
	if whole == "" {
		whole = "0"
	}
	if fraction == "" {
		fraction = "0"
	}
	return whole + "." + fraction, nil
}

func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || !t.Equal(t.Truncate(time.Millisecond)) {
		return t, fmt.Errorf("%q isn't a time like 2026-12-16T16:00:00Z, to the millisecond at most", s)
	}
	return t.UTC(), nil
}

// The root hash of the Canton Data Standard v0.2.0
func (p dataPoint) rootHash() [sha256.Size]byte {
	names := make([]string, 0, len(p.Values))
	for name := range p.Values {
		names = append(names, name)
	}
	slices.Sort(names)
	entries := make([]string, len(names))
	for i, name := range names {
		entries[i] = hash(list(hash(name), p.Values[name].hash))
	}
	values := hash("map|1|" + hash(list(entries...)))
	return sha256.Sum256([]byte(list(hashTime(p.PublishedAt), hashTime(p.ExpiresAt), hash(p.SchemaVersion), values)))
}

func list(hashes ...string) string {
	return strconv.Itoa(len(hashes)) + "|" + strings.Join(hashes, "|")
}

func hashTime(t time.Time) string {
	return hash(strconv.FormatInt(t.UnixMilli(), 10))
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func post(url, name string, stdout io.Writer) error {
	body, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if !json.Valid(body) {
		return fmt.Errorf("%s isn't JSON in UTF-8", name)
	}
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, strings.TrimSpace(string(data)))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the intake answered %s", resp.Status)
	}
	var answer struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(data, &answer) != nil || !slices.Contains([]string{"accepted", "pending", "outdated", "duplicate"}, answer.Status) {
		return fmt.Errorf("%s didn't answer like an intake", url)
	}
	return nil
}

func accept(key *secp256k1.PrivateKey, cardFile, termsFile string, s submission.Statement, now time.Time) (string, error) {
	cardPath, err := filepath.Abs(cardFile)
	if err != nil {
		return "", err
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(cardPath)))
	v, err := validator.New()
	if err != nil {
		return "", err
	}
	entry, err := readEntry(v, root, cardPath)
	if err != nil {
		return "", err
	}
	s.PublicKey, s.Network, s.AdminParty = publicKey(key), entry.Network, entry.AdminParty
	for _, k := range entry.IssuerKeys {
		if k.PublicKey == s.PublicKey {
			s.Kid = k.Kid
		}
	}
	if s.Kid == "" {
		return "", fmt.Errorf("%s has no issuerKeys entry for the publicKey %s", cardFile, s.PublicKey)
	}
	folders, err := os.ReadDir(filepath.Join(root, entry.Network))
	if err != nil {
		return "", err
	}
	var websites []string
	for _, folder := range folders {
		name := filepath.Join(root, entry.Network, folder.Name(), "info.json")
		var other struct {
			AdminParty string                `json:"adminParty"`
			Website    string                `json:"website"`
			IssuerKeys []validator.IssuerKey `json:"issuerKeys"`
		}
		data, err := os.ReadFile(name)
		if err != nil || json.Unmarshal(data, &other) != nil || other.AdminParty != s.AdminParty ||
			!slices.ContainsFunc(other.IssuerKeys, func(k validator.IssuerKey) bool { return k.PublicKey == s.PublicKey }) {
			continue
		}
		listing, err := readEntry(v, root, name)
		if err != nil {
			return "", err
		}
		s.Assets, websites = append(s.Assets, listing.AssetKey), append(websites, other.Website)
	}
	slices.Sort(s.Assets)
	termsPath, err := filepath.Abs(termsFile)
	if err != nil {
		return "", err
	}
	terms, err := filepath.Rel(root, termsPath)
	versions, _ := os.ReadDir(filepath.Join(root, "terms"))
	if err != nil || !submission.ValidTermsPath(filepath.ToSlash(terms)) || !slices.ContainsFunc(versions, func(e os.DirEntry) bool {
		return "terms/"+e.Name() == filepath.ToSlash(terms) && e.Type().IsRegular()
	}) {
		return "", errors.New(`-terms: give a file directly in terms/ of the card's checkout, by its exact name of letters, digits, ".", "_" and "-"`)
	}
	data, err := os.ReadFile(termsPath)
	if err != nil {
		return "", err
	}
	if s.TermsVersion, err = submission.TermsVersion(data); err != nil {
		return "", fmt.Errorf("-terms: %s %w", termsFile, err)
	}
	s.TermsPath, s.Date = filepath.ToSlash(terms), now.UTC().Format(time.DateOnly)
	if _, err := submission.ParseStatement(s.Lines()); err != nil {
		return "", err
	}
	for _, website := range websites {
		if !submission.EmailOnSite(s.Email, website) {
			return "", fmt.Errorf("-email: %s isn't on the domain of %s", s.Email, website)
		}
	}
	digest := s.Digest()
	a := submission.Acceptance{Statement: s.Lines(), Signature: hex.EncodeToString(ecdsa.Sign(key, digest[:]).Serialize())}
	name := filepath.Join(filepath.Dir(cardFile), s.FileName())
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", err
	}
	_, err = f.Write(a.Encode())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func readEntry(v *validator.Validator, root, name string) (validator.Entry, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return validator.Entry{}, err
	}
	rel, err := filepath.Rel(root, name)
	if err != nil {
		return validator.Entry{}, err
	}
	return v.Validate(filepath.ToSlash(rel), data)
}
