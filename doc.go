// Package posta provides an opt-in, offline store-and-forward local mailbox
// for structured work invitations, strictly independent of Comlink speech.
//
// Security properties:
//   - Authenticated encryption using ephemeral X25519 ECDH, HKDF-SHA256 with a
//     fresh 32-byte salt and domain-separated info, and AES-256-GCM with a fresh
//     12-byte random nonce per envelope.
//   - Sender authentication using Ed25519 signatures verified against separately
//     pinned sender public identities (Encrypt-then-Sign).
//   - Canonical AAD and signature binding over all envelope metadata, key
//     material, creation time, and expiry timestamp.
//   - Public verification via Verify without decryption or replay mutation,
//     separated from consuming Open.
//   - Atomic no-overwrite deposit via staging file + hard link (os.Link).
//   - Persistent replay suppression across mailbox reopens using atomic marker
//     files storing only envelope identifiers and digests (never plaintext).
//   - Strict structured work-invitation schema with no transcript capture, plus
//     versioned workflow profiles (Constraints["profile"]) and signed transfer
//     descriptors and deposit receipts.
//
// Contract freeze and managed/legacy split:
//   - posta/envelope/v1, posta/invitation/v1, posta/identity/v1, and legacy
//     Mailbox replay behavior are frozen for backward compatibility (including
//     Instantia replay drills).
//   - Envelope.Digest returns the canonical cryptographic transcript digest
//     (posta/envelope/v1/digest), which is distinct from BytesSHA256 over the
//     exact serialized JSON bytes used by TransferDescriptor.
//   - Legacy Mailbox directories (inbox/ and replay/) and immutable PinStore
//     records must remain strictly separate from any managed spool or database;
//     never point a legacy Mailbox client and a managed service at the same
//     directory or downgrade managed state into a legacy mailbox.
package posta

const (
	// EnvelopeVersion identifies the wire format for sealed envelopes.
	EnvelopeVersion = "posta/envelope/v1"

	// InvitationSchema identifies the structured work-invitation payload schema.
	InvitationSchema = "posta/invitation/v1"

	// IdentitySchema identifies serialized identity records.
	IdentitySchema = "posta/identity/v1"

	// TransferDescriptorSchema identifies signed byte-transfer descriptors.
	TransferDescriptorSchema = "posta/transfer-descriptor/v1"

	// DepositReceiptSchema identifies signed envelope deposit receipts.
	DepositReceiptSchema = "posta/deposit-receipt/v1"

	// CipherSuite describes the cryptographic primitives used by EnvelopeVersion.
	CipherSuite = "X25519-HKDF-SHA256-AES256GCM-Ed25519"
)
