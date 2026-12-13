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
//   - Atomic no-overwrite deposit via staging file + hard link (os.Link).
//   - Persistent replay suppression across mailbox reopens using atomic marker
//     files storing only envelope identifiers and digests (never plaintext).
//   - Strict structured work-invitation schema with no transcript capture.
//
// Experimental status: posta is a local-mailbox milestone intended for offline
// evaluation and integration prototyping. See README.md for explicit limits.
package posta

const (
	// EnvelopeVersion identifies the wire format for sealed envelopes.
	EnvelopeVersion = "posta/envelope/v1"

	// InvitationSchema identifies the structured work-invitation payload schema.
	InvitationSchema = "posta/invitation/v1"

	// IdentitySchema identifies serialized identity records.
	IdentitySchema = "posta/identity/v1"

	// CipherSuite describes the cryptographic primitives used by EnvelopeVersion.
	CipherSuite = "X25519-HKDF-SHA256-AES256GCM-Ed25519"
)
