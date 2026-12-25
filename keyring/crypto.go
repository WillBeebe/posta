package keyring

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/posta"
)

const maxIDLength = 64

// fixed valid non-zero scalar used solely to trigger Go's RFC 7748 low-order point check.
var x25519ValidationProbe = func() *ecdh.PrivateKey {
	sum := sha256.Sum256([]byte("posta/keyring/v1/x25519-probe-scalar"))
	key, err := ecdh.X25519().NewPrivateKey(sum[:])
	if err != nil {
		panic(err)
	}
	return key
}()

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

func validateSHA256Digest(v string) error {
	if !strings.HasPrefix(v, "sha256:") {
		return fmt.Errorf("must have sha256: prefix")
	}
	hexPart := strings.TrimPrefix(v, "sha256:")
	if len(hexPart) != 64 {
		return fmt.Errorf("sha256 hex digest must be 64 characters")
	}
	if _, err := hex.DecodeString(hexPart); err != nil {
		return fmt.Errorf("invalid hex digest: %v", err)
	}
	return nil
}

func validatePublicIdentityFull(pub posta.PublicIdentity) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	edPub, err := pub.Ed25519PublicKey()
	if err != nil {
		return err
	}
	if isAllZero(edPub) {
		return fmt.Errorf("%w: all-zero ed25519 public key", ErrInvalidIdentity)
	}
	xPub, err := pub.X25519PublicKey()
	if err != nil {
		return err
	}
	if isAllZero(xPub.Bytes()) {
		return fmt.Errorf("%w: all-zero x25519 public key", ErrInvalidIdentity)
	}
	shared, err := x25519ValidationProbe.ECDH(xPub)
	if err != nil || isAllZero(shared) {
		return fmt.Errorf("%w: low-order or invalid x25519 public key", ErrInvalidIdentity)
	}
	clear(shared)
	return nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func validateKeysRotated(oldPub, newPub posta.PublicIdentity) error {
	if oldPub.ID != newPub.ID {
		return fmt.Errorf("%w: contact id mismatch (%q != %q)", ErrInvalidRotation, oldPub.ID, newPub.ID)
	}
	if subtle.ConstantTimeCompare([]byte(oldPub.Fingerprint), []byte(newPub.Fingerprint)) == 1 {
		return fmt.Errorf("%w: new fingerprint must differ from old fingerprint", ErrInvalidRotation)
	}
	if subtle.ConstantTimeCompare([]byte(oldPub.Ed25519Public), []byte(newPub.Ed25519Public)) == 1 {
		return fmt.Errorf("%w: new ed25519 public key must differ from old key", ErrInvalidRotation)
	}
	if subtle.ConstantTimeCompare([]byte(oldPub.X25519Public), []byte(newPub.X25519Public)) == 1 {
		return fmt.Errorf("%w: new x25519 public key must differ from old key", ErrInvalidRotation)
	}
	return nil
}

func sameKeyMaterial(a, b posta.PublicIdentity) bool {
	return subtle.ConstantTimeCompare([]byte(a.Fingerprint), []byte(b.Fingerprint)) == 1 ||
		subtle.ConstantTimeCompare([]byte(a.Ed25519Public), []byte(b.Ed25519Public)) == 1 ||
		subtle.ConstantTimeCompare([]byte(a.X25519Public), []byte(b.X25519Public)) == 1
}

func appendLP(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	return append(dst, data...)
}

func appendTimeLP(dst []byte, t time.Time) []byte {
	u := t.UTC()
	dst = appendLP(dst, []byte(u.Format(time.RFC3339Nano)))
	dst = binary.BigEndian.AppendUint64(dst, uint64(u.UnixNano()))
	return dst
}

func buildRotationBody(stmt *RotationStatement) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/key-rotation/v1/body"))
	buf = appendLP(buf, []byte(stmt.Schema))
	buf = appendLP(buf, []byte(stmt.ContactID))
	buf = binary.BigEndian.AppendUint64(buf, stmt.OldGeneration)
	buf = binary.BigEndian.AppendUint64(buf, stmt.NewGeneration)
	buf = appendLP(buf, []byte(stmt.OldFingerprint))
	buf = appendLP(buf, []byte(stmt.NewFingerprint))
	buf = appendLP(buf, []byte(stmt.NewPublic.Schema))
	buf = appendLP(buf, []byte(stmt.NewPublic.ID))
	buf = appendLP(buf, []byte(stmt.NewPublic.Ed25519Public))
	buf = appendLP(buf, []byte(stmt.NewPublic.X25519Public))
	buf = appendLP(buf, []byte(stmt.NewPublic.Fingerprint))
	buf = appendTimeLP(buf, stmt.IssuedAt)
	buf = appendTimeLP(buf, stmt.ActivatedAt)
	buf = appendTimeLP(buf, stmt.RetiresAt)
	return buf
}

func buildRotationRoleInput(role string, body []byte) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/key-rotation/v1/role:"+role))
	buf = append(buf, body...)
	return buf
}

// StatementDigest returns a deterministic SHA-256 digest over a signed RotationStatement.
func StatementDigest(stmt *RotationStatement) (string, error) {
	if stmt == nil {
		return "", fmt.Errorf("%w: nil rotation statement", ErrInvalidRotation)
	}
	body := buildRotationBody(stmt)
	h := sha256.New()
	var buf []byte
	buf = appendLP(buf, []byte("posta/key-rotation/v1/digest"))
	buf = appendLP(buf, body)
	buf = appendLP(buf, []byte(stmt.OldSignature))
	buf = appendLP(buf, []byte(stmt.NewSignature))
	h.Write(buf)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// CreateRotationStatement constructs and dual-signs a versioned key-rotation statement
// binding contact ID, old/new fingerprints, monotonic generation, and activation/retirement timestamps.
func CreateRotationStatement(oldPriv, newPriv *posta.PrivateIdentity, opts RotationOptions) (*RotationStatement, error) {
	if err := oldPriv.Validate(); err != nil {
		return nil, fmt.Errorf("old identity: %w", err)
	}
	if err := newPriv.Validate(); err != nil {
		return nil, fmt.Errorf("new identity: %w", err)
	}
	if err := validatePublicIdentityFull(oldPriv.Public); err != nil {
		return nil, fmt.Errorf("old identity: %w", err)
	}
	if err := validatePublicIdentityFull(newPriv.Public); err != nil {
		return nil, fmt.Errorf("new identity: %w", err)
	}
	if err := validateKeysRotated(oldPriv.Public, newPriv.Public); err != nil {
		return nil, err
	}
	if opts.NewGeneration == 0 || opts.NewGeneration != opts.OldGeneration+1 {
		return nil, fmt.Errorf("%w: new generation %d must equal old generation %d + 1",
			ErrNonMonotonicGeneration, opts.NewGeneration, opts.OldGeneration)
	}
	if opts.ActivatedAt.IsZero() {
		return nil, fmt.Errorf("%w: activated_at is required", ErrInvalidRotation)
	}
	activatedAt := opts.ActivatedAt.UTC()
	issuedAt := activatedAt
	if !opts.IssuedAt.IsZero() {
		issuedAt = opts.IssuedAt.UTC()
	}
	retiresAt := activatedAt
	if !opts.RetiresAt.IsZero() {
		retiresAt = opts.RetiresAt.UTC()
	}
	if retiresAt.Before(activatedAt) {
		return nil, fmt.Errorf("%w: retires_at (%s) precedes activated_at (%s)",
			ErrInvalidRotation, retiresAt, activatedAt)
	}
	maxOverlap := opts.MaxRotationOverlap
	if maxOverlap == 0 {
		maxOverlap = DefaultMaxRotationOverlap
	}
	if maxOverlap < 0 {
		return nil, fmt.Errorf("%w: negative max rotation overlap", ErrInvalidPolicy)
	}
	if retiresAt.Sub(activatedAt) > maxOverlap {
		return nil, fmt.Errorf("%w: rotation overlap %s exceeds maximum %s",
			ErrInvalidRotation, retiresAt.Sub(activatedAt), maxOverlap)
	}

	stmt := &RotationStatement{
		Schema:         RotationStatementSchema,
		ContactID:      oldPriv.ID,
		OldGeneration:  opts.OldGeneration,
		NewGeneration:  opts.NewGeneration,
		OldFingerprint: oldPriv.Public.Fingerprint,
		NewFingerprint: newPriv.Public.Fingerprint,
		NewPublic:      newPriv.Public,
		IssuedAt:       issuedAt,
		ActivatedAt:    activatedAt,
		RetiresAt:      retiresAt,
	}

	body := buildRotationBody(stmt)

	oldEdPriv, err := oldPriv.Ed25519PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(oldEdPriv)

	newEdPriv, err := newPriv.Ed25519PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(newEdPriv)

	oldSig := ed25519.Sign(oldEdPriv, buildRotationRoleInput("old", body))
	newSig := ed25519.Sign(newEdPriv, buildRotationRoleInput("new", body))
	stmt.OldSignature = base64.StdEncoding.EncodeToString(oldSig)
	stmt.NewSignature = base64.StdEncoding.EncodeToString(newSig)

	if err := VerifyRotationStatementWithLimit(stmt, oldPriv.Public, maxOverlap); err != nil {
		return nil, err
	}
	return stmt, nil
}

// VerifyRotationStatement validates a RotationStatement's structure, key material
// (both Ed25519 and X25519), timestamps, and dual Ed25519 signatures using DefaultMaxRotationOverlap.
func VerifyRotationStatement(stmt *RotationStatement, expectedOld posta.PublicIdentity) error {
	return VerifyRotationStatementWithLimit(stmt, expectedOld, DefaultMaxRotationOverlap)
}

// VerifyRotationStatementWithLimit validates a RotationStatement with an explicit maxOverlap bound.
func VerifyRotationStatementWithLimit(stmt *RotationStatement, expectedOld posta.PublicIdentity, maxOverlap time.Duration) error {
	if stmt == nil {
		return fmt.Errorf("%w: nil rotation statement", ErrInvalidRotation)
	}
	if stmt.Schema != RotationStatementSchema {
		return fmt.Errorf("%w: unsupported schema %q", ErrInvalidRotation, stmt.Schema)
	}
	if err := validateSafeID(stmt.ContactID); err != nil {
		return fmt.Errorf("%w: contact_id: %v", ErrInvalidRotation, err)
	}
	if stmt.NewGeneration == 0 || stmt.NewGeneration != stmt.OldGeneration+1 {
		return fmt.Errorf("%w: new generation %d must equal old generation %d + 1",
			ErrNonMonotonicGeneration, stmt.NewGeneration, stmt.OldGeneration)
	}
	if maxOverlap <= 0 {
		maxOverlap = DefaultMaxRotationOverlap
	}
	if stmt.IssuedAt.IsZero() || stmt.ActivatedAt.IsZero() || stmt.RetiresAt.IsZero() {
		return fmt.Errorf("%w: issued_at, activated_at, and retires_at are required", ErrInvalidRotation)
	}
	activatedAt := stmt.ActivatedAt.UTC()
	retiresAt := stmt.RetiresAt.UTC()
	if retiresAt.Before(activatedAt) {
		return fmt.Errorf("%w: retires_at (%s) precedes activated_at (%s)",
			ErrInvalidRotation, retiresAt, activatedAt)
	}
	if retiresAt.Sub(activatedAt) > maxOverlap {
		return fmt.Errorf("%w: rotation overlap %s exceeds maximum %s",
			ErrInvalidRotation, retiresAt.Sub(activatedAt), maxOverlap)
	}

	if err := validatePublicIdentityFull(expectedOld); err != nil {
		return fmt.Errorf("expected old identity: %w", err)
	}
	if expectedOld.ID != stmt.ContactID {
		return fmt.Errorf("%w: contact_id %q does not match expected old identity %q",
			ErrInvalidRotation, stmt.ContactID, expectedOld.ID)
	}
	if err := validateSHA256Digest(stmt.OldFingerprint); err != nil {
		return fmt.Errorf("%w: old_fingerprint: %v", ErrInvalidRotation, err)
	}
	if subtle.ConstantTimeCompare([]byte(expectedOld.Fingerprint), []byte(stmt.OldFingerprint)) != 1 {
		return fmt.Errorf("%w: old_fingerprint mismatch", ErrInvalidRotation)
	}

	if err := validatePublicIdentityFull(stmt.NewPublic); err != nil {
		return fmt.Errorf("new identity: %w", err)
	}
	if stmt.NewPublic.ID != stmt.ContactID {
		return fmt.Errorf("%w: new_public.id %q does not match contact_id %q",
			ErrInvalidRotation, stmt.NewPublic.ID, stmt.ContactID)
	}
	if err := validateSHA256Digest(stmt.NewFingerprint); err != nil {
		return fmt.Errorf("%w: new_fingerprint: %v", ErrInvalidRotation, err)
	}
	if subtle.ConstantTimeCompare([]byte(stmt.NewPublic.Fingerprint), []byte(stmt.NewFingerprint)) != 1 {
		return fmt.Errorf("%w: new_fingerprint mismatch", ErrInvalidRotation)
	}
	if err := validateKeysRotated(expectedOld, stmt.NewPublic); err != nil {
		return err
	}

	oldSig, err := base64.StdEncoding.DecodeString(stmt.OldSignature)
	if err != nil || len(oldSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid old_signature encoding", ErrInvalidSignature)
	}
	newSig, err := base64.StdEncoding.DecodeString(stmt.NewSignature)
	if err != nil || len(newSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid new_signature encoding", ErrInvalidSignature)
	}

	oldEdPub, err := expectedOld.Ed25519PublicKey()
	if err != nil {
		return err
	}
	newEdPub, err := stmt.NewPublic.Ed25519PublicKey()
	if err != nil {
		return err
	}

	body := buildRotationBody(stmt)
	if !ed25519.Verify(oldEdPub, buildRotationRoleInput("old", body), oldSig) {
		return fmt.Errorf("%w: old key signature invalid", ErrInvalidSignature)
	}
	if !ed25519.Verify(newEdPub, buildRotationRoleInput("new", body), newSig) {
		return fmt.Errorf("%w: new key signature invalid", ErrInvalidSignature)
	}
	return nil
}

func computeStateDigest(st *keyringState) string {
	h := sha256.New()
	var buf []byte
	buf = appendLP(buf, []byte("posta/keyring/v1/state"))
	buf = appendLP(buf, []byte(st.Schema))
	buf = binary.BigEndian.AppendUint64(buf, st.StateSeq)
	buf = appendLP(buf, []byte(st.PrevStateDigest))
	if st.LegacyMigrationDone {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	if st.LegacyMigratedAt != nil {
		buf = append(buf, 1)
		buf = appendTimeLP(buf, *st.LegacyMigratedAt)
	} else {
		buf = append(buf, 0)
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(st.LegacyMigrationCount))
	buf = appendTimeLP(buf, st.HighWaterTime)
	buf = appendTimeLP(buf, st.UpdatedAt)

	ids := make([]string, 0, len(st.Contacts))
	for id := range st.Contacts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(ids)))
	for _, id := range ids {
		c := st.Contacts[id]
		buf = appendLP(buf, []byte(c.Schema))
		buf = appendLP(buf, []byte(c.ContactID))
		if c.RequiresRePin {
			buf = append(buf, 1)
		} else {
			buf = append(buf, 0)
		}
		buf = appendTimeLP(buf, c.LastTrustRefreshAt)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(c.Generations)))
		for _, g := range c.Generations {
			buf = binary.BigEndian.AppendUint64(buf, g.Generation)
			buf = appendLP(buf, []byte(g.Public.ID))
			buf = appendLP(buf, []byte(g.Public.Ed25519Public))
			buf = appendLP(buf, []byte(g.Public.X25519Public))
			buf = appendLP(buf, []byte(g.Public.Fingerprint))
			buf = appendLP(buf, []byte(g.Status))
			buf = appendLP(buf, []byte(g.Source))
			buf = appendLP(buf, []byte(g.OutOfBandMethod))
			buf = appendTimeLP(buf, g.ActivatedAt)
			if !g.RetiresAt.IsZero() {
				buf = append(buf, 1)
				buf = appendTimeLP(buf, g.RetiresAt)
			} else {
				buf = append(buf, 0)
			}
			if g.SupersededAt != nil {
				buf = append(buf, 1)
				buf = appendTimeLP(buf, *g.SupersededAt)
			} else {
				buf = append(buf, 0)
			}
			if g.RevokedAt != nil {
				buf = append(buf, 1)
				buf = appendTimeLP(buf, *g.RevokedAt)
			} else {
				buf = append(buf, 0)
			}
			buf = appendLP(buf, []byte(g.RevokedBy))
			buf = appendLP(buf, []byte(g.RevocationReason))
			buf = appendLP(buf, []byte(g.StatementDigest))
		}
	}
	h.Write(buf)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
