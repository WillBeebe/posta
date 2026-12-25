package posta

import "errors"

var (
	// ErrInvalidIdentity indicates malformed, incomplete, or inconsistent key material.
	ErrInvalidIdentity = errors.New("posta: invalid identity")

	// ErrPinConflict indicates a pinned identity ID already exists with different key material.
	ErrPinConflict = errors.New("posta: pinned identity key conflict")

	// ErrPinNotFound indicates no separately pinned public identity exists for the requested ID.
	ErrPinNotFound = errors.New("posta: pinned identity not found")

	// ErrInvalidInvitation indicates a malformed work invitation or a no-transcript policy violation.
	ErrInvalidInvitation = errors.New("posta: invalid work invitation")

	// ErrTranscriptDisallowed indicates an invitation attempted to carry conversation transcripts.
	ErrTranscriptDisallowed = errors.New("posta: transcript capture is disallowed")

	// ErrInvalidEnvelope indicates structurally invalid envelope data or unsupported version.
	ErrInvalidEnvelope = errors.New("posta: invalid envelope")

	// ErrWrongRecipient indicates the recipient private identity does not match the envelope.
	ErrWrongRecipient = errors.New("posta: wrong recipient")

	// ErrSenderMismatch indicates the separately pinned sender identity does not match the envelope.
	ErrSenderMismatch = errors.New("posta: sender identity mismatch")

	// ErrInvalidSignature indicates Ed25519 verification failed against the pinned sender key.
	ErrInvalidSignature = errors.New("posta: invalid sender signature")

	// ErrDecryptionFailed indicates authenticated decryption (AES-256-GCM) failed.
	ErrDecryptionFailed = errors.New("posta: authenticated decryption failed")

	// ErrExpired indicates the envelope has passed its bound expiry timestamp.
	ErrExpired = errors.New("posta: envelope expired")

	// ErrNotYetValid indicates the envelope's creation timestamp is unreasonably far in the future.
	ErrNotYetValid = errors.New("posta: envelope not yet valid")

	// ErrAlreadyExists indicates an envelope with the same ID already exists in the mailbox.
	ErrAlreadyExists = errors.New("posta: envelope already exists")

	// ErrNotFound indicates the requested envelope does not exist in the mailbox.
	ErrNotFound = errors.New("posta: envelope not found")

	// ErrReplay indicates the envelope (by ID or digest) was already opened and suppressed.
	ErrReplay = errors.New("posta: replay suppressed")

	// ErrUnknownProfile indicates Constraints["profile"] is missing or uses an unsupported profile version.
	ErrUnknownProfile = errors.New("posta: unknown workflow profile")

	// ErrInvalidProfile indicates a workflow profile invitation failed required/forbidden field or binding checks.
	ErrInvalidProfile = errors.New("posta: invalid workflow profile")

	// ErrInvalidDescriptor indicates a malformed, expired, mismatched, or unverified TransferDescriptor.
	ErrInvalidDescriptor = errors.New("posta: invalid transfer descriptor")

	// ErrInvalidReceipt indicates a malformed, mismatched, or unverified DepositReceipt.
	ErrInvalidReceipt = errors.New("posta: invalid deposit receipt")
)
