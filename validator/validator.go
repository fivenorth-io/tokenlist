// Package validator validates Loop tokenlist metadata without fetching network resources.
package validator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/fivenorth-io/tokenlist/schema"
	"github.com/santhosh-tekuri/jsonschema/v5"
)

type Entry struct {
	Path         string
	Network      string
	AssetKey     string
	AdminParty   string
	InstrumentID string
	IssuerName   string
	RegistryURL  string
	Logo         string
	Decimals     int64
	IssuerKeys   []IssuerKey
	IssuerFeedID string
}

type Validator struct{ schema *jsonschema.Schema }

const maxLogoBytes = 2_000_000

func New() (*Validator, error) {
	compiled, err := jsonschema.CompileString("asset.schema.json", schema.Asset)
	if err != nil {
		return nil, err
	}
	return &Validator{schema: compiled}, nil
}

func safePath(p string) bool {
	return fs.ValidPath(p) && p != "." && !strings.ContainsAny(p, "\\:%?#\x00")
}

// Validate checks one metadata document. filename is relative to the repo root.
func (v *Validator) Validate(filename string, data []byte) (Entry, error) {
	var entry Entry
	if len(data) > 64<<10 {
		return entry, fmt.Errorf("%s: metadata exceeds 64 KiB", filename)
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return entry, fmt.Errorf("%s: %w", filename, err)
	}
	if err := v.schema.Validate(value); err != nil {
		return entry, fmt.Errorf("%s: %s", filename, schemaReason(err))
	}
	// Match the integer decoding used by registry consumers, not just JSON Schema's numeric equality.
	var integers struct {
		SchemaVersion int    `json:"schemaVersion"`
		Decimals      *int64 `json:"decimals"`
		Pricing       struct {
			Sources []struct {
				MaxAge     *int64 `json:"maxAge"`
				MaxMoveBps *int64 `json:"maxMoveBps"`
			} `json:"sources"`
		} `json:"pricing"`
	}
	if err := json.Unmarshal(data, &integers); err != nil {
		return entry, fmt.Errorf("%s: %w", filename, err)
	}
	fields := value.(map[string]any)
	entry = Entry{Path: filename, Network: fields["network"].(string), AssetKey: fields["assetKey"].(string), AdminParty: fields["adminParty"].(string), InstrumentID: fields["instrumentId"].(string), IssuerName: fields["issuerName"].(string), RegistryURL: fields["registryUrl"].(string), Logo: fields["logo"].(string)}
	entry.Decimals = *integers.Decimals
	entry.IssuerKeys, entry.IssuerFeedID = issuerKeys(fields), issuerFeedID(fields)
	if err := validateReservedKey(entry); err != nil {
		return entry, err
	}
	description, _ := fields["description"].(string)
	if strings.ContainsFunc(description, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return entry, fmt.Errorf("%s: description has characters that aren't printable", filename)
	}
	if err := validateProviderOrder(fields); err != nil {
		return entry, fmt.Errorf("%s: %w", filename, err)
	}
	parts := strings.Split(filename, "/")
	if !safePath(filename) || len(parts) != 3 || parts[0] != entry.Network || parts[2] != "info.json" {
		return entry, fmt.Errorf("%s: expected <network>/<asset>/info.json matching network", filename)
	}
	if !safePath(entry.Logo) {
		return entry, fmt.Errorf("%s: unsafe relative logo path", filename)
	}
	if strings.ToLower(path.Ext(entry.Logo)) != ".png" {
		return entry, fmt.Errorf("%s: logo must be a PNG", filename)
	}
	for _, key := range []string{"website", "registryUrl"} {
		u, err := url.Parse(fields[key].(string))
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return entry, fmt.Errorf("%s: invalid %s", filename, key)
		}
	}
	if err := validateIssuerSigning(entry, fields); err != nil {
		return entry, fmt.Errorf("%s: %w", filename, err)
	}
	return entry, nil
}

// schemaReason names the field and its problem, without the local path that the schema library adds.
func schemaReason(err error) string {
	var problem *jsonschema.ValidationError
	if !errors.As(err, &problem) {
		return err.Error()
	}
	for len(problem.Causes) > 0 {
		problem = problem.Causes[0]
	}
	return strings.TrimPrefix(problem.InstanceLocation+": "+problem.Message, ": ")
}

// ValidateSet checks uniqueness and issuer consistency within each network. Asset keys must stay
// unique after lowercasing, because consumers look assets up by the lowercased key. An issuer key
// can't be on entries in two networks or of two admin parties in one network. Within an admin
// party in a network, a key keeps the same kid and codec on every entry, and a kid, ignoring case,
// names one key. An issuer feed ID, ignoring case, is on one entry only.
func ValidateSet(entries []Entry) error {
	keys, identities, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	issuers, urls := map[string]string{}, map[string]string{}
	keyNetworks, feeds := map[string]string{}, map[string]bool{}
	keyAdmins, keyKids, kidKeys, keyCodecs := map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
	for _, e := range entries {
		admin := e.Network + "\x00" + e.AdminParty
		key, identity := e.Network+"\x00"+strings.ToLower(e.AssetKey), admin+"\x00"+e.InstrumentID
		if keys[key] || identities[identity] || paths[e.Path] {
			return fmt.Errorf("%s: duplicate asset key, identity, or path", e.Path)
		}
		keys[key], identities[identity], paths[e.Path] = true, true, true
		if name, ok := issuers[admin]; ok && name != e.IssuerName {
			return fmt.Errorf("%s: inconsistent issuerName for admin", e.Path)
		}
		if endpoint, ok := urls[admin]; ok && endpoint != e.RegistryURL {
			return fmt.Errorf("%s: inconsistent registryUrl for admin", e.Path)
		}
		issuers[admin], urls[admin] = e.IssuerName, e.RegistryURL
		for _, k := range e.IssuerKeys {
			if network, ok := keyNetworks[k.PublicKey]; ok && network != e.Network {
				return fmt.Errorf("%s: issuer key is already used in %s; use a separate key per network", e.Path, network)
			}
			if party, ok := keyAdmins[k.PublicKey]; ok && party != e.AdminParty {
				return fmt.Errorf("%s: issuer key is already used by another admin party in %s; use a separate key per admin party", e.Path, e.Network)
			}
			if listed, ok := keyKids[k.PublicKey]; ok && listed != k.Kid {
				return fmt.Errorf("%s: issuer key %q is already listed as %q; keep one kid per key", e.Path, k.Kid, listed)
			}
			if codec, ok := keyCodecs[k.PublicKey]; ok && codec != k.Codec {
				return fmt.Errorf("%s: issuer key %q is already listed with codec %q; a new codec needs a new key", e.Path, k.Kid, codec)
			}
			kid := admin + "\x00" + strings.ToLower(k.Kid)
			if publicKey, ok := kidKeys[kid]; ok && publicKey != k.PublicKey {
				return fmt.Errorf("%s: kid %q already names another key of this admin party; use a new kid for a new key", e.Path, k.Kid)
			}
			keyNetworks[k.PublicKey], keyAdmins[k.PublicKey], keyKids[k.PublicKey], kidKeys[kid], keyCodecs[k.PublicKey] = e.Network, e.AdminParty, k.Kid, k.PublicKey, k.Codec
		}
		if feed := strings.ToLower(e.IssuerFeedID); feed != "" {
			if feeds[feed] {
				return fmt.Errorf("%s: duplicate issuer feed ID %q", e.Path, e.IssuerFeedID)
			}
			feeds[feed] = true
		}
	}
	return nil
}

// ValidateTransition preserves public keys, on-chain identities, and decimals.
func ValidateTransition(previous, current []Entry) error {
	identities := map[string]Entry{}
	for _, e := range current {
		identities[e.Network+"\x00"+e.AdminParty+"\x00"+e.InstrumentID] = e
	}
	for _, e := range previous {
		next, ok := identities[e.Network+"\x00"+e.AdminParty+"\x00"+e.InstrumentID]
		if !ok || next.AssetKey != e.AssetKey {
			return fmt.Errorf("%s: asset removed, identity changed, or assetKey renamed; disable instead", e.Path)
		}
		if next.Decimals != e.Decimals {
			return fmt.Errorf("%s: decimals cannot change for an existing asset", e.Path)
		}
	}
	return nil
}

// ReadIdentities reads the base revision without applying current metadata or logo rules.
func ReadIdentities(root fs.FS) ([]Entry, error) {
	var entries []Entry
	err := fs.WalkDir(root, ".", func(filename string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && filename == ".git" {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: symlinks are not allowed", filename)
		}
		if d.IsDir() || d.Name() != "info.json" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 64<<10 {
			return fmt.Errorf("%s: invalid metadata file", filename)
		}
		data, err := fs.ReadFile(root, filename)
		if err != nil {
			return err
		}
		var identity struct {
			Network      string `json:"network"`
			AssetKey     string `json:"assetKey"`
			AdminParty   string `json:"adminParty"`
			InstrumentID string `json:"instrumentId"`
			Decimals     *int64 `json:"decimals"`
		}
		if err := json.Unmarshal(data, &identity); err != nil {
			return fmt.Errorf("%s: %w", filename, err)
		}
		if identity.Decimals == nil {
			return fmt.Errorf("%s: missing base decimals", filename)
		}
		parts := strings.Split(filename, "/")
		if !safePath(filename) || len(parts) != 3 || parts[0] != identity.Network {
			return fmt.Errorf("%s: invalid identity path", filename)
		}
		for _, field := range []string{identity.Network, identity.AssetKey, identity.AdminParty, identity.InstrumentID} {
			if strings.TrimSpace(field) == "" || strings.ContainsRune(field, 0) {
				return fmt.Errorf("%s: missing or invalid identity field", filename)
			}
		}
		entries = append(entries, Entry{Path: filename, Network: identity.Network, AssetKey: identity.AssetKey, AdminParty: identity.AdminParty, InstrumentID: identity.InstrumentID, Decimals: *identity.Decimals})
		return nil
	})
	return entries, err
}

func validatePNG(root fs.FS, filename string) error {
	f, err := root.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLogoBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxLogoBytes {
		return fmt.Errorf("logo exceeds 2 MB")
	}
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid PNG: %w", err)
	}
	if config.Width != config.Height || config.Width < 128 || config.Width > 1024 {
		return fmt.Errorf("PNG must be square, from 128x128 to 1024x1024 pixels")
	}
	// Check dimensions before allocating pixels, then verify the complete image.
	if _, err := png.Decode(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("invalid PNG: %w", err)
	}
	return nil
}

// ValidateLogo checks the logo an entry points to, relative to its info.json.
func ValidateLogo(root fs.FS, entry Entry) error {
	logoPath := path.Join(path.Dir(entry.Path), entry.Logo)
	logo, err := fs.Stat(root, logoPath)
	if err != nil {
		return fmt.Errorf("%s: logo: %w", entry.Path, err)
	}
	if !logo.Mode().IsRegular() || logo.Size() == 0 {
		return fmt.Errorf("%s: logo must be a nonempty regular file", entry.Path)
	}
	if logo.Size() > maxLogoBytes {
		return fmt.Errorf("%s: logo exceeds 2 MB", entry.Path)
	}
	if err := validatePNG(root, logoPath); err != nil {
		return fmt.Errorf("%s: logo: %w", entry.Path, err)
	}
	return nil
}

// ValidateRepository checks all info.json files and referenced logos. Legacy logo-only folders are allowed.
func (v *Validator) ValidateRepository(root fs.FS) ([]Entry, error) {
	var entries []Entry
	err := fs.WalkDir(root, ".", func(filename string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && filename == ".git" {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: symlinks are not allowed", filename)
		}
		// Include legacy logos that do not yet have an info.json reference.
		if !d.IsDir() {
			switch strings.ToLower(path.Ext(filename)) {
			case ".png", ".svg", ".jpg", ".jpeg":
				info, err := d.Info()
				if err != nil {
					return err
				}
				if info.Size() > maxLogoBytes {
					return fmt.Errorf("%s: logo exceeds 2 MB", filename)
				}
			}
		}
		if d.IsDir() || d.Name() != "info.json" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 64<<10 {
			return fmt.Errorf("%s: invalid metadata file", filename)
		}
		data, err := fs.ReadFile(root, filename)
		if err != nil {
			return err
		}
		entry, err := v.Validate(filename, data)
		if err != nil {
			return err
		}
		if err := ValidateLogo(root, entry); err != nil {
			return err
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, ValidateSet(entries)
}
