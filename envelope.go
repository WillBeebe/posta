package posta

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const (
	hkdfSaltSize = 32
	aes256KeyLen = 32
	gcmNonceSize = 12
	gcmTagSize   = 16

	// DefaultMaxClockSkew allows small clock drift on CreatedAt while still
	// rejecting envelopes stamped unreasonably far into the future.
	DefaultMaxClockSkew = 5 * time.Minute

	// MaxEnvelopeBytes bounds serialized envelope JSON bytes before parsing in
	// bounded admission paths.
	MaxEnvelopeBytes = 64 * 1024
)

// Envelope is a self-contained, encrypted, sender-signed store-and-forward unit.
// All metadata fields, key material, creation time, and expiry time are bound
// into both the AEAD Associated Data (AAD) and the Ed25519 signature.
type Envelope struct {
	Version              string `json:"version"`
	CipherSuite          string `json:"cipher_suite"`
	EnvelopeID           string `json:"envelope_id"`
	SenderID             string `json:"sender_id"`
	SenderFingerprint    string `json:"sender_fingerprint"`
	RecipientID          string `json:"recipient_id"`
	RecipientFingerprint string `json:"recipient_fingerprint"`
	EphemeralX25519Pub   string `json:"ephemeral_x25519_pub"`
	HKDFSalt             string `json:"hkdf_salt"`
	Nonce                string `json:"nonce"`
	CreatedAt            string `json:"created_at"`
	ExpiresAt            string `json:"expires_at"`
	ContentType          string `json:"content_type"`
	Ciphertext           string `json:"ciphertext"`
	Signature            string `json:"signature"`
}

// SealOptions configures envelope creation.
type SealOptions struct {
	// EnvelopeID overrides the randomly generated envelope identifier when non-empty.
	EnvelopeID string

	// Now overrides the current UTC time when non-zero.
	Now time.Time

	// TTL sets ExpiresAt = Now + TTL when ExpiresAt is zero. Must be positive.
	TTL time.Duration

	// ExpiresAt sets an explicit expiry timestamp (must be strictly after Now).
	ExpiresAt time.Time
}

// OpenOptions configures verification when opening a sealed envelope.
type OpenOptions struct {
	// Now overrides the current UTC time when non-zero.
	Now time.Time

	// MaxClockSkew overrides DefaultMaxClockSkew when positive.
	MaxClockSkew time.Duration
}

// OpenedInvitation contains the decrypted structured work invitation and verified envelope metadata.
type OpenedInvitation struct {
	EnvelopeID     string     `json:"envelope_id"`
	EnvelopeDigest string     `json:"envelope_digest"`
	SenderID       string     `json:"sender_id"`
	RecipientID    string     `json:"recipient_id"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	Invitation     Invitation `json:"invitation"`
}

// NewEnvelopeID generates a random filename-safe envelope identifier.
func NewEnvelopeID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("posta: generate envelope id: %w", err)
	}
	return "env-" + hex.EncodeToString(b[:]), nil
}

// Seal encrypts and signs a structured Invitation from sender to recipient.
// Uses ephemeral X25519 ECDH -> HKDF-SHA256 (fresh 32-byte salt + metadata-bound info)
// -> AES-256-GCM (fresh 12-byte nonce + canonical metadata/expiry AAD) -> Ed25519 signature.
func Seal(sender *PrivateIdentity, recipient PublicIdentity, inv Invitation, opts SealOptions) (*Envelope, error) {
	if err := sender.Validate(); err != nil {
		return nil, fmt.Errorf("sender: %w", err)
	}
	if err := recipient.Validate(); err != nil {
		return nil, fmt.Errorf("recipient: %w", err)
	}

	plaintext, err := MarshalInvitation(inv)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)

	envID := opts.EnvelopeID
	if envID == "" {
		envID, err = NewEnvelopeID()
		if err != nil {
			return nil, err
		}
	} else if err := validateSafeID(envID); err != nil {
		return nil, fmt.Errorf("%w: envelope_id: %v", ErrInvalidEnvelope, err)
	}

	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}

	var expiresAt time.Time
	switch {
	case !opts.ExpiresAt.IsZero():
		expiresAt = opts.ExpiresAt.UTC()
	case opts.TTL > 0:
		expiresAt = now.Add(opts.TTL)
	default:
		return nil, fmt.Errorf("%w: positive TTL or ExpiresAt is required", ErrExpired)
	}
	if !expiresAt.After(now) {
		return nil, fmt.Errorf("%w: expires_at must be after created_at", ErrExpired)
	}

	recipientXPub, err := recipient.X25519PublicKey()
	if err != nil {
		return nil, err
	}
	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("posta: generate ephemeral x25519 key: %w", err)
	}
	ephemPubBytes := ephemPriv.PublicKey().Bytes()

	sharedSecret, err := ephemPriv.ECDH(recipientXPub)
	if err != nil {
		return nil, fmt.Errorf("posta: x25519 ecdh: %w", err)
	}
	defer clear(sharedSecret)

	salt := make([]byte, hkdfSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("posta: generate hkdf salt: %w", err)
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("posta: generate aead nonce: %w", err)
	}

	env := &Envelope{
		Version:              EnvelopeVersion,
		CipherSuite:          CipherSuite,
		EnvelopeID:           envID,
		SenderID:             sender.ID,
		SenderFingerprint:    sender.Public.Fingerprint,
		RecipientID:          recipient.ID,
		RecipientFingerprint: recipient.Fingerprint,
		EphemeralX25519Pub:   base64.StdEncoding.EncodeToString(ephemPubBytes),
		HKDFSalt:             base64.StdEncoding.EncodeToString(salt),
		Nonce:                base64.StdEncoding.EncodeToString(nonce),
		CreatedAt:            now.Format(time.RFC3339Nano),
		ExpiresAt:            expiresAt.Format(time.RFC3339Nano),
		ContentType:          InvitationSchema,
	}

	aad := buildEnvelopeAAD(env, ephemPubBytes, salt, now, expiresAt)
	aeadKey, err := deriveEnvelopeKey(sharedSecret, salt, aad)
	if err != nil {
		return nil, err
	}
	defer clear(aeadKey)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("posta: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("posta: aes-gcm: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	env.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)

	senderEdPriv, err := sender.Ed25519PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(senderEdPriv)

	sigInput := buildSignatureInput(aad, nonce, ciphertext)
	sig := ed25519.Sign(senderEdPriv, sigInput)
	env.Signature = base64.StdEncoding.EncodeToString(sig)

	return env, nil
}

// Verify checks envelope structure, sender identity and Ed25519 signature (against pinnedSender),
// recipient identity binding (against recipientPub), and the bound creation/expiry time window
// without decrypting the payload or mutating any mailbox replay state.
func Verify(env *Envelope, recipientPub, pinnedSender PublicIdentity, opts OpenOptions) error {
	if err := recipientPub.Validate(); err != nil {
		return fmt.Errorf("recipient: %w", err)
	}
	if err := pinnedSender.Validate(); err != nil {
		return fmt.Errorf("pinned sender: %w", err)
	}

	parsed, err := parseEnvelope(env)
	if err != nil {
		return err
	}

	// Verify pinned sender binding before signature verification.
	if env.SenderID != pinnedSender.ID ||
		subtle.ConstantTimeCompare([]byte(env.SenderFingerprint), []byte(pinnedSender.Fingerprint)) != 1 {
		return fmt.Errorf("%w: envelope sender %q (%s) does not match pinned %q (%s)",
			ErrSenderMismatch, env.SenderID, env.SenderFingerprint, pinnedSender.ID, pinnedSender.Fingerprint)
	}

	// Verify Ed25519 sender signature over canonical metadata + nonce + ciphertext FIRST.
	senderEdPub, err := pinnedSender.Ed25519PublicKey()
	if err != nil {
		return err
	}
	sigInput := buildSignatureInput(parsed.aad, parsed.nonce, parsed.ciphertext)
	if !ed25519.Verify(senderEdPub, sigInput, parsed.signature) {
		return ErrInvalidSignature
	}

	// Verify intended recipient matches recipientPub.
	if env.RecipientID != recipientPub.ID ||
		subtle.ConstantTimeCompare([]byte(env.RecipientFingerprint), []byte(recipientPub.Fingerprint)) != 1 {
		return fmt.Errorf("%w: envelope addressed to %q, verified for %q",
			ErrWrongRecipient, env.RecipientID, recipientPub.ID)
	}

	// Enforce bound creation and expiry timestamps.
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}
	skew := opts.MaxClockSkew
	if skew <= 0 {
		skew = DefaultMaxClockSkew
	}
	if parsed.createdAt.After(now.Add(skew)) {
		return fmt.Errorf("%w: created_at %s is beyond clock skew", ErrNotYetValid, env.CreatedAt)
	}
	if !now.Before(parsed.expiresAt) {
		return fmt.Errorf("%w: expired at %s", ErrExpired, env.ExpiresAt)
	}

	return nil
}

// Open verifies the envelope's sender signature (against pinnedSender), checks recipient
// binding and expiry by delegating to Verify, decrypts the AES-256-GCM payload using
// recipient's X25519 key, and validates the structured work invitation.
func Open(env *Envelope, recipient *PrivateIdentity, pinnedSender PublicIdentity, opts OpenOptions) (*OpenedInvitation, error) {
	if err := recipient.Validate(); err != nil {
		return nil, fmt.Errorf("recipient: %w", err)
	}
	if err := Verify(env, recipient.Public, pinnedSender, opts); err != nil {
		return nil, err
	}
	parsed, err := parseEnvelope(env)
	if err != nil {
		return nil, err
	}

	// Perform X25519 ECDH, HKDF-SHA256 derivation, and AES-256-GCM authenticated decryption.
	recipientXPriv, err := recipient.X25519PrivateKey()
	if err != nil {
		return nil, err
	}
	sharedSecret, err := recipientXPriv.ECDH(parsed.ephemPub)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 ecdh failed", ErrDecryptionFailed)
	}
	defer clear(sharedSecret)

	aeadKey, err := deriveEnvelopeKey(sharedSecret, parsed.salt, parsed.aad)
	if err != nil {
		return nil, err
	}
	defer clear(aeadKey)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("posta: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("posta: aes-gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, parsed.nonce, parsed.ciphertext, parsed.aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer clear(plaintext)

	inv, err := UnmarshalInvitation(plaintext)
	if err != nil {
		return nil, err
	}

	digest, err := env.Digest()
	if err != nil {
		return nil, err
	}

	return &OpenedInvitation{
		EnvelopeID:     env.EnvelopeID,
		EnvelopeDigest: digest,
		SenderID:       env.SenderID,
		RecipientID:    env.RecipientID,
		CreatedAt:      parsed.createdAt,
		ExpiresAt:      parsed.expiresAt,
		Invitation:     inv,
	}, nil
}

// Digest computes a deterministic SHA-256 content digest of the envelope's
// canonical cryptographic transcript (AAD + nonce + ciphertext + signature).
func (e *Envelope) Digest() (string, error) {
	parsed, err := parseEnvelope(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	var buf []byte
	buf = appendLP(buf, []byte("posta/envelope/v1/digest"))
	buf = appendLP(buf, parsed.aad)
	buf = appendLP(buf, parsed.nonce)
	buf = appendLP(buf, parsed.ciphertext)
	buf = appendLP(buf, parsed.signature)
	h.Write(buf)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateStructure checks that the envelope's fields, encodings, and timestamps are well-formed.
func (e *Envelope) ValidateStructure() error {
	_, err := parseEnvelope(e)
	return err
}

// MarshalEnvelope serializes an Envelope to indented JSON after structural validation.
func MarshalEnvelope(env *Envelope) ([]byte, error) {
	if err := env.ValidateStructure(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("posta: marshal envelope: %w", err)
	}
	return append(data, '\n'), nil
}

// BytesSHA256 computes the canonical lowercase sha256:<hex> digest of raw serialized bytes.
// For serialized envelope files, this differs from Envelope.Digest(), which hashes the
// canonical cryptographic transcript rather than JSON formatting.
func BytesSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// UnmarshalEnvelopeBounded enforces a byte-size limit before decoding and structurally
// validating an Envelope JSON document. When maxBytes <= 0, MaxEnvelopeBytes is used.
func UnmarshalEnvelopeBounded(data []byte, maxBytes int) (*Envelope, error) {
	if maxBytes <= 0 {
		maxBytes = MaxEnvelopeBytes
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty envelope payload", ErrInvalidEnvelope)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: envelope payload (%d bytes) exceeds limit (%d bytes)", ErrInvalidEnvelope, len(data), maxBytes)
	}
	return UnmarshalEnvelope(data)
}

// UnmarshalEnvelope strictly decodes and structurally validates an Envelope JSON document.
func UnmarshalEnvelope(data []byte) (*Envelope, error) {
	var env Envelope
	if err := decodeStrictJSON(data, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if err := env.ValidateStructure(); err != nil {
		return nil, err
	}
	return &env, nil
}

type parsedEnvelope struct {
	ephemPub   *ecdh.PublicKey
	ephemBytes []byte
	salt       []byte
	nonce      []byte
	ciphertext []byte
	signature  []byte
	createdAt  time.Time
	expiresAt  time.Time
	aad        []byte
}

func parseEnvelope(env *Envelope) (*parsedEnvelope, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	if env.Version != EnvelopeVersion {
		return nil, fmt.Errorf("%w: unsupported version %q", ErrInvalidEnvelope, env.Version)
	}
	if env.CipherSuite != CipherSuite {
		return nil, fmt.Errorf("%w: unsupported cipher suite %q", ErrInvalidEnvelope, env.CipherSuite)
	}
	if env.ContentType != InvitationSchema {
		return nil, fmt.Errorf("%w: unsupported content_type %q", ErrInvalidEnvelope, env.ContentType)
	}
	if err := validateSafeID(env.EnvelopeID); err != nil {
		return nil, fmt.Errorf("%w: envelope_id: %v", ErrInvalidEnvelope, err)
	}
	if err := validateSafeID(env.SenderID); err != nil {
		return nil, fmt.Errorf("%w: sender_id: %v", ErrInvalidEnvelope, err)
	}
	if err := validateSafeID(env.RecipientID); err != nil {
		return nil, fmt.Errorf("%w: recipient_id: %v", ErrInvalidEnvelope, err)
	}
	if err := validateSHA256Digest(env.SenderFingerprint); err != nil {
		return nil, fmt.Errorf("%w: sender_fingerprint: %v", ErrInvalidEnvelope, err)
	}
	if err := validateSHA256Digest(env.RecipientFingerprint); err != nil {
		return nil, fmt.Errorf("%w: recipient_fingerprint: %v", ErrInvalidEnvelope, err)
	}

	ephemBytes, err := base64.StdEncoding.DecodeString(env.EphemeralX25519Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral_x25519_pub encoding", ErrInvalidEnvelope)
	}
	ephemPub, err := ecdh.X25519().NewPublicKey(ephemBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral_x25519_pub: %v", ErrInvalidEnvelope, err)
	}

	salt, err := base64.StdEncoding.DecodeString(env.HKDFSalt)
	if err != nil || len(salt) != hkdfSaltSize {
		return nil, fmt.Errorf("%w: invalid hkdf_salt", ErrInvalidEnvelope)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != gcmNonceSize {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidEnvelope)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) < gcmTagSize {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidEnvelope)
	}
	signature, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidEnvelope)
	}

	createdAt, err := time.Parse(time.RFC3339Nano, env.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid created_at: %v", ErrInvalidEnvelope, err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, env.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expires_at: %v", ErrInvalidEnvelope, err)
	}
	createdAt = createdAt.UTC()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(createdAt) {
		return nil, fmt.Errorf("%w: expires_at must be after created_at", ErrInvalidEnvelope)
	}

	aad := buildEnvelopeAAD(env, ephemBytes, salt, createdAt, expiresAt)
	return &parsedEnvelope{
		ephemPub:   ephemPub,
		ephemBytes: ephemBytes,
		salt:       salt,
		nonce:      nonce,
		ciphertext: ciphertext,
		signature:  signature,
		createdAt:  createdAt,
		expiresAt:  expiresAt,
		aad:        aad,
	}, nil
}

func buildEnvelopeAAD(env *Envelope, ephemPubBytes, salt []byte, createdAt, expiresAt time.Time) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/envelope/v1/aad"))
	buf = appendLP(buf, []byte(env.Version))
	buf = appendLP(buf, []byte(env.CipherSuite))
	buf = appendLP(buf, []byte(env.EnvelopeID))
	buf = appendLP(buf, []byte(env.SenderID))
	buf = appendLP(buf, []byte(env.SenderFingerprint))
	buf = appendLP(buf, []byte(env.RecipientID))
	buf = appendLP(buf, []byte(env.RecipientFingerprint))
	buf = appendLP(buf, ephemPubBytes)
	buf = appendLP(buf, salt)
	buf = appendLP(buf, []byte(env.CreatedAt))
	buf = appendLP(buf, []byte(env.ExpiresAt))
	buf = binary.BigEndian.AppendUint64(buf, uint64(createdAt.UTC().UnixNano()))
	buf = binary.BigEndian.AppendUint64(buf, uint64(expiresAt.UTC().UnixNano()))
	buf = appendLP(buf, []byte(env.ContentType))
	return buf
}

func deriveEnvelopeKey(sharedSecret, salt, aad []byte) ([]byte, error) {
	aadHash := sha256.Sum256(aad)
	info := "posta/envelope/v1/aes256gcm:" + hex.EncodeToString(aadHash[:])
	key, err := hkdf.Key(sha256.New, sharedSecret, salt, info, aes256KeyLen)
	if err != nil {
		return nil, fmt.Errorf("posta: hkdf key derivation: %w", err)
	}
	return key, nil
}

func buildSignatureInput(aad, nonce, ciphertext []byte) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/envelope/v1/sig"))
	buf = appendLP(buf, aad)
	buf = appendLP(buf, nonce)
	buf = appendLP(buf, ciphertext)
	return buf
}
