package posta

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxIDLength = 64

// PublicIdentity is a shareable, pinnable public key bundle for a posta participant.
// Receivers must pin sender PublicIdentity records out-of-band before opening envelopes.
type PublicIdentity struct {
	Schema        string `json:"schema"`
	ID            string `json:"id"`
	Ed25519Public string `json:"ed25519_public"`
	X25519Public  string `json:"x25519_public"`
	Fingerprint   string `json:"fingerprint"`
}

// PrivateIdentity holds a participant's secret Ed25519 signing seed and X25519
// decryption scalar alongside its PublicIdentity. Never publish or commit private
// identity files.
type PrivateIdentity struct {
	Schema        string         `json:"schema"`
	ID            string         `json:"id"`
	Ed25519Seed   string         `json:"ed25519_seed"`
	X25519Private string         `json:"x25519_private"`
	Public        PublicIdentity `json:"public"`
}

// GenerateIdentity creates a new random Ed25519 + X25519 identity for id.
func GenerateIdentity(id string) (*PrivateIdentity, error) {
	if err := validateSafeID(id); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIdentity, err)
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("posta: generate ed25519 key: %w", err)
	}

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("posta: generate x25519 key: %w", err)
	}
	xPubBytes := xPriv.PublicKey().Bytes()

	pub := PublicIdentity{
		Schema:        IdentitySchema,
		ID:            id,
		Ed25519Public: base64.StdEncoding.EncodeToString(edPub),
		X25519Public:  base64.StdEncoding.EncodeToString(xPubBytes),
		Fingerprint:   computeIdentityFingerprint(id, edPub, xPubBytes),
	}

	priv := &PrivateIdentity{
		Schema:        IdentitySchema,
		ID:            id,
		Ed25519Seed:   base64.StdEncoding.EncodeToString(edPriv.Seed()),
		X25519Private: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		Public:        pub,
	}

	if err := priv.Validate(); err != nil {
		return nil, err
	}
	return priv, nil
}

// Validate verifies structural validity, key sizes, and fingerprint binding.
func (p PublicIdentity) Validate() error {
	if p.Schema != IdentitySchema {
		return fmt.Errorf("%w: unsupported schema %q", ErrInvalidIdentity, p.Schema)
	}
	if err := validateSafeID(p.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIdentity, err)
	}
	edPub, err := p.Ed25519PublicKey()
	if err != nil {
		return err
	}
	xPub, err := p.X25519PublicKey()
	if err != nil {
		return err
	}
	wantFP := computeIdentityFingerprint(p.ID, edPub, xPub.Bytes())
	if subtle.ConstantTimeCompare([]byte(p.Fingerprint), []byte(wantFP)) != 1 {
		return fmt.Errorf("%w: fingerprint mismatch", ErrInvalidIdentity)
	}
	return nil
}

// Ed25519PublicKey parses and returns the Ed25519 public verification key.
func (p PublicIdentity) Ed25519PublicKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(p.Ed25519Public)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 public key", ErrInvalidIdentity)
	}
	return ed25519.PublicKey(raw), nil
}

// X25519PublicKey parses and returns the X25519 public key.
func (p PublicIdentity) X25519PublicKey() (*ecdh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(p.X25519Public)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x25519 public key encoding", ErrInvalidIdentity)
	}
	key, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x25519 public key: %v", ErrInvalidIdentity, err)
	}
	return key, nil
}

// Equal reports whether two PublicIdentity records have identical ID, keys, and fingerprint.
func (p PublicIdentity) Equal(other PublicIdentity) bool {
	return p.Schema == other.Schema &&
		p.ID == other.ID &&
		subtle.ConstantTimeCompare([]byte(p.Ed25519Public), []byte(other.Ed25519Public)) == 1 &&
		subtle.ConstantTimeCompare([]byte(p.X25519Public), []byte(other.X25519Public)) == 1 &&
		subtle.ConstantTimeCompare([]byte(p.Fingerprint), []byte(other.Fingerprint)) == 1
}

// Validate verifies private key material matches the embedded PublicIdentity.
func (p *PrivateIdentity) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: nil private identity", ErrInvalidIdentity)
	}
	if p.Schema != IdentitySchema {
		return fmt.Errorf("%w: unsupported schema %q", ErrInvalidIdentity, p.Schema)
	}
	if err := p.Public.Validate(); err != nil {
		return err
	}
	if p.ID != p.Public.ID {
		return fmt.Errorf("%w: private/public id mismatch", ErrInvalidIdentity)
	}

	edPriv, err := p.Ed25519PrivateKey()
	if err != nil {
		return err
	}
	edPub, err := p.Public.Ed25519PublicKey()
	if err != nil {
		return err
	}
	derivedEdPub := edPriv.Public().(ed25519.PublicKey)
	if subtle.ConstantTimeCompare(derivedEdPub, edPub) != 1 {
		return fmt.Errorf("%w: ed25519 private key does not match public key", ErrInvalidIdentity)
	}

	xPriv, err := p.X25519PrivateKey()
	if err != nil {
		return err
	}
	xPub, err := p.Public.X25519PublicKey()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(xPriv.PublicKey().Bytes(), xPub.Bytes()) != 1 {
		return fmt.Errorf("%w: x25519 private key does not match public key", ErrInvalidIdentity)
	}

	return nil
}

// Ed25519PrivateKey derives and returns the Ed25519 private key from the stored seed.
func (p *PrivateIdentity) Ed25519PrivateKey() (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(p.Ed25519Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: invalid ed25519 seed", ErrInvalidIdentity)
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

// X25519PrivateKey parses and returns the X25519 private key.
func (p *PrivateIdentity) X25519PrivateKey() (*ecdh.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(p.X25519Private)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x25519 private key encoding", ErrInvalidIdentity)
	}
	defer clear(raw)
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x25519 private key: %v", ErrInvalidIdentity, err)
	}
	return key, nil
}

// SavePrivateIdentity writes a PrivateIdentity to path with 0600 permissions.
// When overwrite is false, existing files are never overwritten.
func SavePrivateIdentity(path string, id *PrivateIdentity, overwrite bool) error {
	if err := id.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("posta: marshal private identity: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("posta: create private identity dir: %w", err)
	}
	return writeFileAtomic(path, data, 0o600, overwrite)
}

// LoadPrivateIdentity reads and validates a PrivateIdentity from path.
func LoadPrivateIdentity(path string) (*PrivateIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("posta: read private identity: %w", err)
	}
	var id PrivateIdentity
	if err := decodeStrictJSON(data, &id); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIdentity, err)
	}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	return &id, nil
}

// SavePublicIdentity writes a shareable PublicIdentity to path with 0644 permissions.
// When overwrite is false, existing files are never overwritten.
func SavePublicIdentity(path string, pub PublicIdentity, overwrite bool) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return fmt.Errorf("posta: marshal public identity: %w", err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("posta: create public identity dir: %w", err)
	}
	return writeFileAtomic(path, data, 0o644, overwrite)
}

// LoadPublicIdentity reads and validates a PublicIdentity from path.
func LoadPublicIdentity(path string) (PublicIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PublicIdentity{}, fmt.Errorf("posta: read public identity: %w", err)
	}
	var pub PublicIdentity
	if err := decodeStrictJSON(data, &pub); err != nil {
		return PublicIdentity{}, fmt.Errorf("%w: %v", ErrInvalidIdentity, err)
	}
	if err := pub.Validate(); err != nil {
		return PublicIdentity{}, err
	}
	return pub, nil
}

// PinStore manages separately pinned PublicIdentity files in a local directory.
// Once an ID is pinned, attempting to pin conflicting key material fails with ErrPinConflict.
type PinStore struct {
	dir string
}

// OpenPinStore initializes or opens a directory of separately pinned public identities.
func OpenPinStore(dir string) (*PinStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty pin store directory", ErrInvalidIdentity)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("posta: create pin store dir: %w", err)
	}
	return &PinStore{dir: dir}, nil
}

// Pin stores pub in the pin store without overwriting conflicting keys.
// Pinning an identical PublicIdentity is idempotent.
func (s *PinStore) Pin(pub PublicIdentity) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	target := s.pinPath(pub.ID)
	data, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return fmt.Errorf("posta: marshal pinned identity: %w", err)
	}
	data = append(data, '\n')

	err = writeFileAtomic(target, data, 0o644, false)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrAlreadyExists) {
		return err
	}

	existing, loadErr := LoadPublicIdentity(target)
	if loadErr != nil {
		return fmt.Errorf("%w: existing pin unreadable: %v", ErrPinConflict, loadErr)
	}
	if existing.Equal(pub) {
		return nil
	}
	return fmt.Errorf("%w: id %q already pinned with fingerprint %s (got %s)",
		ErrPinConflict, pub.ID, existing.Fingerprint, pub.Fingerprint)
}

// Lookup returns the pinned PublicIdentity for id.
func (s *PinStore) Lookup(id string) (PublicIdentity, error) {
	if err := validateSafeID(id); err != nil {
		return PublicIdentity{}, fmt.Errorf("%w: %v", ErrInvalidIdentity, err)
	}
	target := s.pinPath(id)
	pub, err := LoadPublicIdentity(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PublicIdentity{}, fmt.Errorf("%w: %q", ErrPinNotFound, id)
		}
		return PublicIdentity{}, err
	}
	if pub.ID != id {
		return PublicIdentity{}, fmt.Errorf("%w: pin file %q contains id %q", ErrInvalidIdentity, id, pub.ID)
	}
	return pub, nil
}

// List returns all pinned identities sorted by ID.
func (s *PinStore) List() ([]PublicIdentity, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("posta: list pin store: %w", err)
	}
	var out []PublicIdentity
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pub.json") {
			continue
		}
		pub, err := LoadPublicIdentity(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("posta: load pin %s: %w", entry.Name(), err)
		}
		out = append(out, pub)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *PinStore) pinPath(id string) string {
	return filepath.Join(s.dir, id+".pub.json")
}

func computeIdentityFingerprint(id string, edPub, xPub []byte) string {
	h := sha256.New()
	var buf []byte
	buf = appendLP(buf, []byte("posta/identity-fp/v1"))
	buf = appendLP(buf, []byte(id))
	buf = appendLP(buf, edPub)
	buf = appendLP(buf, xPub)
	h.Write(buf)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func appendLP(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	return append(dst, data...)
}

func validateSafeID(id string) error {
	if len(id) == 0 || len(id) > maxIDLength {
		return fmt.Errorf("id length must be 1..%d", maxIDLength)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isPunct := c == '.' || c == '_' || c == '-'
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("id %q must start with ASCII letter or digit", id)
		}
		if !isAlphaNum && !isPunct {
			return fmt.Errorf("id %q contains disallowed character %q", id, c)
		}
	}
	if strings.Contains(id, "..") {
		return fmt.Errorf("id %q must not contain '..'", id)
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// writeFileAtomic writes data to a temporary file in target's directory, syncs it,
// and atomically publishes it. When overwrite is false, os.Link ensures an existing
// destination is never overwritten (returning ErrAlreadyExists).
func writeFileAtomic(target string, data []byte, perm os.FileMode, overwrite bool) error {
	dir := filepath.Dir(target)
	tmpFile, err := os.CreateTemp(dir, ".posta-tmp-*")
	if err != nil {
		return fmt.Errorf("posta: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("posta: chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("posta: write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("posta: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("posta: close temp file: %w", err)
	}

	if overwrite {
		if err := os.Rename(tmpPath, target); err != nil {
			return fmt.Errorf("posta: rename temp file: %w", err)
		}
		cleanup = false
	} else {
		if err := os.Link(tmpPath, target); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", ErrAlreadyExists, filepath.Base(target))
			}
			return fmt.Errorf("posta: link target file: %w", err)
		}
		// Remove temp link; target retains the inode.
		_ = os.Remove(tmpPath)
		cleanup = false
	}

	_ = syncDir(dir)
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
