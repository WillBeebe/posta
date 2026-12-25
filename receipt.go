package posta

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// DepositStageStagedDropHost records atomic opaque staging on an operator-owned drop host.
	DepositStageStagedDropHost = "staged_drop_host"

	// DepositStageDepositedRecipient records atomic final deposit into the recipient's inbox.
	DepositStageDepositedRecipient = "deposited_recipient"
)

// TransferDescriptor is a sender-signed manifest binding an encrypted envelope's
// canonical transcript digest to its exact serialized byte SHA-256, byte length,
// pinned participants, and transfer expiry prior to a resumable range pull (e.g. Portus).
type TransferDescriptor struct {
	Schema               string `json:"schema"`
	EnvelopeID           string `json:"envelope_id"`
	SenderID             string `json:"sender_id"`
	SenderFingerprint    string `json:"sender_fingerprint"`
	RecipientID          string `json:"recipient_id"`
	RecipientFingerprint string `json:"recipient_fingerprint"`
	EnvelopeDigest       string `json:"envelope_digest"`
	FileSHA256           string `json:"file_sha256"`
	FileSize             int64  `json:"file_size"`
	IssuedAt             string `json:"issued_at"`
	ExpiresAt            string `json:"expires_at"`
	Signature            string `json:"signature"`
}

// TransferDescriptorOptions configures TransferDescriptor creation.
type TransferDescriptorOptions struct {
	// Now overrides the current UTC time when non-zero.
	Now time.Time

	// ExpiresAt optionally caps the descriptor expiry earlier than the envelope's ExpiresAt.
	ExpiresAt time.Time
}

// TransferVerifyOptions configures verification of a TransferDescriptor.
type TransferVerifyOptions struct {
	// Now overrides the current UTC time when non-zero.
	Now time.Time

	// MaxClockSkew overrides DefaultMaxClockSkew when positive.
	MaxClockSkew time.Duration

	// MaxBytes enforces a local maximum serialized byte limit when positive.
	MaxBytes int64
}

// DepositReceipt is a signed delivery attestation binding both envelope participants,
// the canonical envelope digest, the destination stage, and a UTC timestamp.
type DepositReceipt struct {
	Schema               string `json:"schema"`
	EnvelopeID           string `json:"envelope_id"`
	EnvelopeDigest       string `json:"envelope_digest"`
	SenderID             string `json:"sender_id"`
	SenderFingerprint    string `json:"sender_fingerprint"`
	RecipientID          string `json:"recipient_id"`
	RecipientFingerprint string `json:"recipient_fingerprint"`
	SignerID             string `json:"signer_id"`
	SignerFingerprint    string `json:"signer_fingerprint"`
	Stage                string `json:"stage"`
	Timestamp            string `json:"timestamp"`
	Signature            string `json:"signature"`
}

// NewTransferDescriptor signs a TransferDescriptor binding sender, recipient,
// env's canonical transcript digest, and the exact serialized envelope bytes.
func NewTransferDescriptor(sender *PrivateIdentity, env *Envelope, serialized []byte, opts TransferDescriptorOptions) (*TransferDescriptor, error) {
	if err := sender.Validate(); err != nil {
		return nil, fmt.Errorf("sender: %w", err)
	}
	parsedEnv, err := parseEnvelope(env)
	if err != nil {
		return nil, err
	}
	if len(serialized) == 0 {
		return nil, fmt.Errorf("%w: serialized envelope bytes are empty", ErrInvalidDescriptor)
	}
	fileEnv, err := UnmarshalEnvelope(serialized)
	if err != nil {
		return nil, fmt.Errorf("%w: serialized envelope invalid: %w", ErrInvalidDescriptor, err)
	}
	envDigest, err := env.Digest()
	if err != nil {
		return nil, err
	}
	fileDigest, err := fileEnv.Digest()
	if err != nil {
		return nil, err
	}
	if fileEnv.EnvelopeID != env.EnvelopeID ||
		fileEnv.SenderID != env.SenderID ||
		fileEnv.SenderFingerprint != env.SenderFingerprint ||
		fileEnv.RecipientID != env.RecipientID ||
		fileEnv.RecipientFingerprint != env.RecipientFingerprint ||
		fileDigest != envDigest {
		return nil, fmt.Errorf("%w: serialized bytes do not match envelope", ErrInvalidDescriptor)
	}
	if sender.ID != env.SenderID ||
		subtle.ConstantTimeCompare([]byte(sender.Public.Fingerprint), []byte(env.SenderFingerprint)) != 1 {
		return nil, fmt.Errorf("%w: %w: signing identity %q does not match envelope sender %q",
			ErrInvalidDescriptor, ErrSenderMismatch, sender.ID, env.SenderID)
	}

	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := parsedEnv.expiresAt
	if !opts.ExpiresAt.IsZero() {
		customExp := opts.ExpiresAt.UTC()
		if customExp.After(parsedEnv.expiresAt) {
			return nil, fmt.Errorf("%w: descriptor expires_at cannot exceed envelope expires_at", ErrInvalidDescriptor)
		}
		expiresAt = customExp
	}
	if !expiresAt.After(now) {
		return nil, fmt.Errorf("%w: %w: descriptor expires_at must be after issued_at", ErrInvalidDescriptor, ErrExpired)
	}

	desc := &TransferDescriptor{
		Schema:               TransferDescriptorSchema,
		EnvelopeID:           env.EnvelopeID,
		SenderID:             env.SenderID,
		SenderFingerprint:    env.SenderFingerprint,
		RecipientID:          env.RecipientID,
		RecipientFingerprint: env.RecipientFingerprint,
		EnvelopeDigest:       envDigest,
		FileSHA256:           BytesSHA256(serialized),
		FileSize:             int64(len(serialized)),
		IssuedAt:             now.Format(time.RFC3339Nano),
		ExpiresAt:            expiresAt.Format(time.RFC3339Nano),
	}

	sigInput := buildTransferDescriptorSigInput(desc, now, expiresAt)
	senderEdPriv, err := sender.Ed25519PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(senderEdPriv)
	desc.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(senderEdPriv, sigInput))

	return desc, nil
}

// ValidateStructure validates all fields, digest formats, bounds, and timestamps of d.
func (d *TransferDescriptor) ValidateStructure() error {
	_, err := parseTransferDescriptor(d)
	return err
}

// FileSHA256Hex validates d.FileSHA256 and returns the bare 64-character lowercase
// hexadecimal digest (for example, to populate a Portus transfer approval).
func (d *TransferDescriptor) FileSHA256Hex() (string, error) {
	if d == nil {
		return "", fmt.Errorf("%w: nil transfer descriptor", ErrInvalidDescriptor)
	}
	if err := validateCanonicalSHA256Digest(d.FileSHA256); err != nil {
		return "", fmt.Errorf("%w: file_sha256: %v", ErrInvalidDescriptor, err)
	}
	return strings.TrimPrefix(d.FileSHA256, "sha256:"), nil
}

// MarshalTransferDescriptor validates and encodes d to indented JSON with a trailing newline.
func MarshalTransferDescriptor(d *TransferDescriptor) ([]byte, error) {
	if err := d.ValidateStructure(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("posta: marshal transfer descriptor: %w", err)
	}
	return append(data, '\n'), nil
}

// UnmarshalTransferDescriptor strictly decodes and validates a TransferDescriptor JSON document.
func UnmarshalTransferDescriptor(data []byte) (*TransferDescriptor, error) {
	var d TransferDescriptor
	if err := decodeStrictJSON(data, &d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDescriptor, err)
	}
	if err := d.ValidateStructure(); err != nil {
		return nil, err
	}
	return &d, nil
}

// VerifyTransferDescriptor validates d against pinnedSender and recipientPub,
// checks the Ed25519 signature, enforces local max-byte limits, and checks the time window.
func VerifyTransferDescriptor(d *TransferDescriptor, recipientPub, pinnedSender PublicIdentity, opts TransferVerifyOptions) error {
	if err := recipientPub.Validate(); err != nil {
		return fmt.Errorf("recipient: %w", err)
	}
	if err := pinnedSender.Validate(); err != nil {
		return fmt.Errorf("pinned sender: %w", err)
	}
	parsed, err := parseTransferDescriptor(d)
	if err != nil {
		return err
	}

	if d.SenderID != pinnedSender.ID ||
		subtle.ConstantTimeCompare([]byte(d.SenderFingerprint), []byte(pinnedSender.Fingerprint)) != 1 {
		return fmt.Errorf("%w: %w: descriptor sender %q (%s) does not match pinned %q (%s)",
			ErrInvalidDescriptor, ErrSenderMismatch, d.SenderID, d.SenderFingerprint, pinnedSender.ID, pinnedSender.Fingerprint)
	}

	senderEdPub, err := pinnedSender.Ed25519PublicKey()
	if err != nil {
		return err
	}
	sigInput := buildTransferDescriptorSigInput(d, parsed.issuedAt, parsed.expiresAt)
	if !ed25519.Verify(senderEdPub, sigInput, parsed.signature) {
		return fmt.Errorf("%w: %w", ErrInvalidDescriptor, ErrInvalidSignature)
	}

	if d.RecipientID != recipientPub.ID ||
		subtle.ConstantTimeCompare([]byte(d.RecipientFingerprint), []byte(recipientPub.Fingerprint)) != 1 {
		return fmt.Errorf("%w: %w: descriptor addressed to %q, verified for %q",
			ErrInvalidDescriptor, ErrWrongRecipient, d.RecipientID, recipientPub.ID)
	}

	if opts.MaxBytes > 0 && d.FileSize > opts.MaxBytes {
		return fmt.Errorf("%w: file_size %d exceeds local limit %d", ErrInvalidDescriptor, d.FileSize, opts.MaxBytes)
	}

	now, skew := resolveTimeAndSkew(opts.Now, opts.MaxClockSkew)
	if parsed.issuedAt.After(now.Add(skew)) {
		return fmt.Errorf("%w: %w: issued_at %s is beyond clock skew", ErrInvalidDescriptor, ErrNotYetValid, d.IssuedAt)
	}
	if !now.Before(parsed.expiresAt) {
		return fmt.Errorf("%w: %w: expired at %s", ErrInvalidDescriptor, ErrExpired, d.ExpiresAt)
	}

	return nil
}

// VerifyTransferDescriptorBytes confirms that serialized envelope bytes match d's
// byte size, exact FileSHA256, bounded maxBytes, bound envelope identities, and
// canonical EnvelopeDigest.
func VerifyTransferDescriptorBytes(d *TransferDescriptor, serialized []byte, maxBytes int) error {
	parsedDesc, err := parseTransferDescriptor(d)
	if err != nil {
		return err
	}
	if maxBytes > 0 && len(serialized) > maxBytes {
		return fmt.Errorf("%w: serialized bytes (%d) exceed limit (%d)", ErrInvalidDescriptor, len(serialized), maxBytes)
	}
	if int64(len(serialized)) != d.FileSize {
		return fmt.Errorf("%w: serialized size %d does not match descriptor file_size %d",
			ErrInvalidDescriptor, len(serialized), d.FileSize)
	}
	actualSHA := BytesSHA256(serialized)
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(d.FileSHA256)) != 1 {
		return fmt.Errorf("%w: serialized sha256 %s does not match descriptor %s",
			ErrInvalidDescriptor, actualSHA, d.FileSHA256)
	}
	env, err := UnmarshalEnvelope(serialized)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDescriptor, err)
	}
	parsedEnv, err := parseEnvelope(env)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDescriptor, err)
	}
	envDigest, err := env.Digest()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDescriptor, err)
	}
	if env.EnvelopeID != d.EnvelopeID ||
		env.SenderID != d.SenderID ||
		subtle.ConstantTimeCompare([]byte(env.SenderFingerprint), []byte(d.SenderFingerprint)) != 1 ||
		env.RecipientID != d.RecipientID ||
		subtle.ConstantTimeCompare([]byte(env.RecipientFingerprint), []byte(d.RecipientFingerprint)) != 1 ||
		subtle.ConstantTimeCompare([]byte(envDigest), []byte(d.EnvelopeDigest)) != 1 {
		return fmt.Errorf("%w: downloaded envelope metadata or digest does not match descriptor", ErrInvalidDescriptor)
	}
	if parsedDesc.expiresAt.After(parsedEnv.expiresAt) {
		return fmt.Errorf("%w: descriptor expires_at exceeds envelope expires_at", ErrInvalidDescriptor)
	}
	return nil
}

// NewDepositReceipt creates and signs a DepositReceipt binding env's participants,
// canonical digest, destination stage, and UTC timestamp. For deposited_recipient,
// signer must be the addressed recipient identity.
func NewDepositReceipt(signer *PrivateIdentity, env *Envelope, stage string, at time.Time) (*DepositReceipt, error) {
	if err := signer.Validate(); err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	if err := env.ValidateStructure(); err != nil {
		return nil, err
	}
	if !isValidDepositStage(stage) {
		return nil, fmt.Errorf("%w: unsupported stage %q", ErrInvalidReceipt, stage)
	}
	if stage == DepositStageDepositedRecipient {
		if signer.ID != env.RecipientID ||
			subtle.ConstantTimeCompare([]byte(signer.Public.Fingerprint), []byte(env.RecipientFingerprint)) != 1 {
			return nil, fmt.Errorf("%w: %w: %s receipt must be signed by recipient %q",
				ErrInvalidReceipt, ErrWrongRecipient, DepositStageDepositedRecipient, env.RecipientID)
		}
	}

	digest, err := env.Digest()
	if err != nil {
		return nil, err
	}
	ts := at.UTC()
	if at.IsZero() {
		ts = time.Now().UTC()
	}

	r := &DepositReceipt{
		Schema:               DepositReceiptSchema,
		EnvelopeID:           env.EnvelopeID,
		EnvelopeDigest:       digest,
		SenderID:             env.SenderID,
		SenderFingerprint:    env.SenderFingerprint,
		RecipientID:          env.RecipientID,
		RecipientFingerprint: env.RecipientFingerprint,
		SignerID:             signer.ID,
		SignerFingerprint:    signer.Public.Fingerprint,
		Stage:                stage,
		Timestamp:            ts.Format(time.RFC3339Nano),
	}

	sigInput := buildDepositReceiptSigInput(r, ts)
	signerEdPriv, err := signer.Ed25519PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(signerEdPriv)
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(signerEdPriv, sigInput))

	return r, nil
}

// ValidateStructure validates all fields, stage rules, digest formats, and timestamp of r.
func (r *DepositReceipt) ValidateStructure() error {
	_, err := parseDepositReceipt(r)
	return err
}

// MatchesEnvelope verifies that r binds env's envelope_id, sender/recipient IDs
// and fingerprints, and canonical envelope digest.
func (r *DepositReceipt) MatchesEnvelope(env *Envelope) error {
	if _, err := parseDepositReceipt(r); err != nil {
		return err
	}
	if err := env.ValidateStructure(); err != nil {
		return err
	}
	digest, err := env.Digest()
	if err != nil {
		return err
	}
	if r.EnvelopeID != env.EnvelopeID ||
		r.SenderID != env.SenderID ||
		subtle.ConstantTimeCompare([]byte(r.SenderFingerprint), []byte(env.SenderFingerprint)) != 1 ||
		r.RecipientID != env.RecipientID ||
		subtle.ConstantTimeCompare([]byte(r.RecipientFingerprint), []byte(env.RecipientFingerprint)) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.EnvelopeDigest), []byte(digest)) != 1 {
		return fmt.Errorf("%w: receipt does not match envelope %q", ErrInvalidReceipt, env.EnvelopeID)
	}
	return nil
}

// MarshalDepositReceipt validates and encodes r to indented JSON with a trailing newline.
func MarshalDepositReceipt(r *DepositReceipt) ([]byte, error) {
	if err := r.ValidateStructure(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("posta: marshal deposit receipt: %w", err)
	}
	return append(data, '\n'), nil
}

// UnmarshalDepositReceipt strictly decodes and validates a DepositReceipt JSON document.
func UnmarshalDepositReceipt(data []byte) (*DepositReceipt, error) {
	var r DepositReceipt
	if err := decodeStrictJSON(data, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidReceipt, err)
	}
	if err := r.ValidateStructure(); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyDepositReceipt verifies r's structure, pinnedSigner Ed25519 signature,
// sender and recipient identity bindings, stage/signer consistency, and timestamp skew.
func VerifyDepositReceipt(r *DepositReceipt, pinnedSigner, expectedSender, expectedRecipient PublicIdentity, opts OpenOptions) error {
	if err := pinnedSigner.Validate(); err != nil {
		return fmt.Errorf("pinned signer: %w", err)
	}
	if err := expectedSender.Validate(); err != nil {
		return fmt.Errorf("expected sender: %w", err)
	}
	if err := expectedRecipient.Validate(); err != nil {
		return fmt.Errorf("expected recipient: %w", err)
	}

	parsed, err := parseDepositReceipt(r)
	if err != nil {
		return err
	}

	if r.SignerID != pinnedSigner.ID ||
		subtle.ConstantTimeCompare([]byte(r.SignerFingerprint), []byte(pinnedSigner.Fingerprint)) != 1 {
		return fmt.Errorf("%w: %w: receipt signer %q (%s) does not match pinned %q (%s)",
			ErrInvalidReceipt, ErrSenderMismatch, r.SignerID, r.SignerFingerprint, pinnedSigner.ID, pinnedSigner.Fingerprint)
	}

	signerEdPub, err := pinnedSigner.Ed25519PublicKey()
	if err != nil {
		return err
	}
	sigInput := buildDepositReceiptSigInput(r, parsed.timestamp)
	if !ed25519.Verify(signerEdPub, sigInput, parsed.signature) {
		return fmt.Errorf("%w: %w", ErrInvalidReceipt, ErrInvalidSignature)
	}

	if r.SenderID != expectedSender.ID ||
		subtle.ConstantTimeCompare([]byte(r.SenderFingerprint), []byte(expectedSender.Fingerprint)) != 1 {
		return fmt.Errorf("%w: %w: receipt sender %q does not match expected %q",
			ErrInvalidReceipt, ErrSenderMismatch, r.SenderID, expectedSender.ID)
	}
	if r.RecipientID != expectedRecipient.ID ||
		subtle.ConstantTimeCompare([]byte(r.RecipientFingerprint), []byte(expectedRecipient.Fingerprint)) != 1 {
		return fmt.Errorf("%w: %w: receipt recipient %q does not match expected %q",
			ErrInvalidReceipt, ErrWrongRecipient, r.RecipientID, expectedRecipient.ID)
	}
	if r.Stage == DepositStageDepositedRecipient && !pinnedSigner.Equal(expectedRecipient) {
		return fmt.Errorf("%w: %w: %s receipt must be signed by recipient %q",
			ErrInvalidReceipt, ErrWrongRecipient, DepositStageDepositedRecipient, expectedRecipient.ID)
	}

	now, skew := resolveTimeAndSkew(opts.Now, opts.MaxClockSkew)
	if parsed.timestamp.After(now.Add(skew)) {
		return fmt.Errorf("%w: %w: timestamp %s is beyond clock skew", ErrInvalidReceipt, ErrNotYetValid, r.Timestamp)
	}
	return nil
}

type parsedTransferDescriptor struct {
	issuedAt  time.Time
	expiresAt time.Time
	signature []byte
}

func parseTransferDescriptor(d *TransferDescriptor) (*parsedTransferDescriptor, error) {
	if d == nil {
		return nil, fmt.Errorf("%w: nil transfer descriptor", ErrInvalidDescriptor)
	}
	if d.Schema != TransferDescriptorSchema {
		return nil, fmt.Errorf("%w: unsupported schema %q", ErrInvalidDescriptor, d.Schema)
	}
	if err := validateSafeID(d.EnvelopeID); err != nil {
		return nil, fmt.Errorf("%w: envelope_id: %v", ErrInvalidDescriptor, err)
	}
	if err := validateSafeID(d.SenderID); err != nil {
		return nil, fmt.Errorf("%w: sender_id: %v", ErrInvalidDescriptor, err)
	}
	if err := validateSafeID(d.RecipientID); err != nil {
		return nil, fmt.Errorf("%w: recipient_id: %v", ErrInvalidDescriptor, err)
	}
	for name, digest := range map[string]string{
		"sender_fingerprint":    d.SenderFingerprint,
		"recipient_fingerprint": d.RecipientFingerprint,
		"envelope_digest":       d.EnvelopeDigest,
		"file_sha256":           d.FileSHA256,
	} {
		if err := validateCanonicalSHA256Digest(digest); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidDescriptor, name, err)
		}
	}
	if d.FileSize <= 0 {
		return nil, fmt.Errorf("%w: file_size must be positive", ErrInvalidDescriptor)
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, d.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid issued_at: %v", ErrInvalidDescriptor, err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, d.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expires_at: %v", ErrInvalidDescriptor, err)
	}
	issuedAt = issuedAt.UTC()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(issuedAt) {
		return nil, fmt.Errorf("%w: expires_at must be after issued_at", ErrInvalidDescriptor)
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidDescriptor)
	}
	return &parsedTransferDescriptor{
		issuedAt:  issuedAt,
		expiresAt: expiresAt,
		signature: sig,
	}, nil
}

type parsedDepositReceipt struct {
	timestamp time.Time
	signature []byte
}

func parseDepositReceipt(r *DepositReceipt) (*parsedDepositReceipt, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil deposit receipt", ErrInvalidReceipt)
	}
	if r.Schema != DepositReceiptSchema {
		return nil, fmt.Errorf("%w: unsupported schema %q", ErrInvalidReceipt, r.Schema)
	}
	if err := validateSafeID(r.EnvelopeID); err != nil {
		return nil, fmt.Errorf("%w: envelope_id: %v", ErrInvalidReceipt, err)
	}
	if err := validateSafeID(r.SenderID); err != nil {
		return nil, fmt.Errorf("%w: sender_id: %v", ErrInvalidReceipt, err)
	}
	if err := validateSafeID(r.RecipientID); err != nil {
		return nil, fmt.Errorf("%w: recipient_id: %v", ErrInvalidReceipt, err)
	}
	if err := validateSafeID(r.SignerID); err != nil {
		return nil, fmt.Errorf("%w: signer_id: %v", ErrInvalidReceipt, err)
	}
	for name, digest := range map[string]string{
		"envelope_digest":       r.EnvelopeDigest,
		"sender_fingerprint":    r.SenderFingerprint,
		"recipient_fingerprint": r.RecipientFingerprint,
		"signer_fingerprint":    r.SignerFingerprint,
	} {
		if err := validateCanonicalSHA256Digest(digest); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidReceipt, name, err)
		}
	}
	if !isValidDepositStage(r.Stage) {
		return nil, fmt.Errorf("%w: unsupported stage %q", ErrInvalidReceipt, r.Stage)
	}
	if r.Stage == DepositStageDepositedRecipient {
		if r.SignerID != r.RecipientID ||
			subtle.ConstantTimeCompare([]byte(r.SignerFingerprint), []byte(r.RecipientFingerprint)) != 1 {
			return nil, fmt.Errorf("%w: %w: %s receipt signer must match recipient",
				ErrInvalidReceipt, ErrWrongRecipient, DepositStageDepositedRecipient)
		}
	}
	ts, err := time.Parse(time.RFC3339Nano, r.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid timestamp: %v", ErrInvalidReceipt, err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidReceipt)
	}
	return &parsedDepositReceipt{
		timestamp: ts.UTC(),
		signature: sig,
	}, nil
}

func isValidDepositStage(stage string) bool {
	return stage == DepositStageStagedDropHost || stage == DepositStageDepositedRecipient
}

func resolveTimeAndSkew(nowOpt time.Time, skewOpt time.Duration) (time.Time, time.Duration) {
	now := nowOpt.UTC()
	if nowOpt.IsZero() {
		now = time.Now().UTC()
	}
	skew := skewOpt
	if skew <= 0 {
		skew = DefaultMaxClockSkew
	}
	return now, skew
}

func buildTransferDescriptorSigInput(d *TransferDescriptor, issuedAt, expiresAt time.Time) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/transfer-descriptor/v1/sig"))
	buf = appendLP(buf, []byte(d.Schema))
	buf = appendLP(buf, []byte(d.EnvelopeID))
	buf = appendLP(buf, []byte(d.SenderID))
	buf = appendLP(buf, []byte(d.SenderFingerprint))
	buf = appendLP(buf, []byte(d.RecipientID))
	buf = appendLP(buf, []byte(d.RecipientFingerprint))
	buf = appendLP(buf, []byte(d.EnvelopeDigest))
	buf = appendLP(buf, []byte(d.FileSHA256))
	buf = binary.BigEndian.AppendUint64(buf, uint64(d.FileSize))
	buf = appendLP(buf, []byte(d.IssuedAt))
	buf = appendLP(buf, []byte(d.ExpiresAt))
	buf = binary.BigEndian.AppendUint64(buf, uint64(issuedAt.UTC().UnixNano()))
	buf = binary.BigEndian.AppendUint64(buf, uint64(expiresAt.UTC().UnixNano()))
	return buf
}

func buildDepositReceiptSigInput(r *DepositReceipt, ts time.Time) []byte {
	var buf []byte
	buf = appendLP(buf, []byte("posta/deposit-receipt/v1/sig"))
	buf = appendLP(buf, []byte(r.Schema))
	buf = appendLP(buf, []byte(r.EnvelopeID))
	buf = appendLP(buf, []byte(r.EnvelopeDigest))
	buf = appendLP(buf, []byte(r.SenderID))
	buf = appendLP(buf, []byte(r.SenderFingerprint))
	buf = appendLP(buf, []byte(r.RecipientID))
	buf = appendLP(buf, []byte(r.RecipientFingerprint))
	buf = appendLP(buf, []byte(r.SignerID))
	buf = appendLP(buf, []byte(r.SignerFingerprint))
	buf = appendLP(buf, []byte(r.Stage))
	buf = appendLP(buf, []byte(r.Timestamp))
	buf = binary.BigEndian.AppendUint64(buf, uint64(ts.UTC().UnixNano()))
	return buf
}
