package keyring

import (
	"errors"

	"github.com/WillBeebe/posta"
)

var (
	// ErrInvalidIdentity mirrors posta.ErrInvalidIdentity for malformed identity material.
	ErrInvalidIdentity = posta.ErrInvalidIdentity

	// ErrPinConflict mirrors posta.ErrPinConflict for conflicting key pins.
	ErrPinConflict = posta.ErrPinConflict

	// ErrPinNotFound mirrors posta.ErrPinNotFound when a contact is absent from the keyring.
	ErrPinNotFound = posta.ErrPinNotFound

	// ErrInvalidSignature mirrors posta.ErrInvalidSignature for Ed25519 verification failures.
	ErrInvalidSignature = posta.ErrInvalidSignature

	// ErrInvalidKeyring indicates malformed keyring metadata, state, or configuration.
	ErrInvalidKeyring = errors.New("keyring: invalid managed keyring")

	// ErrLegacyPinStoreDir indicates an attempt to open a legacy PinStore directory
	// directly as a managed keyring instead of migrating into a separate directory.
	ErrLegacyPinStoreDir = errors.New("keyring: refusing to open legacy pin store directory directly")

	// ErrMigrationAlreadyDone indicates the one-time legacy PinStore migration
	// has already been completed on this managed keyring.
	ErrMigrationAlreadyDone = errors.New("keyring: legacy pin store migration already completed")

	// ErrInvalidRotation indicates a malformed or semantically invalid rotation statement.
	ErrInvalidRotation = errors.New("keyring: invalid rotation statement")

	// ErrOperatorConfirmation indicates missing or mismatched explicit operator confirmation.
	ErrOperatorConfirmation = errors.New("keyring: explicit operator confirmation required")

	// ErrNonMonotonicGeneration indicates a rotation or repin attempted to reuse,
	// skip, or decrease the monotonic key generation sequence.
	ErrNonMonotonicGeneration = errors.New("keyring: non-monotonic key generation")

	// ErrKeyRevoked indicates the key generation or contact has been compromised or revoked.
	ErrKeyRevoked = errors.New("keyring: key generation revoked")

	// ErrKeyPreviouslyRevoked indicates an attempt to restore or re-pin previously revoked key material.
	ErrKeyPreviouslyRevoked = errors.New("keyring: key material was previously revoked")

	// ErrRePinRequired indicates the contact requires explicit out-of-band re-pinning before use.
	ErrRePinRequired = errors.New("keyring: out-of-band re-pinning required")

	// ErrNoActiveKey indicates the contact currently has no active key generation.
	ErrNoActiveKey = errors.New("keyring: no active key generation")

	// ErrKeyRetired indicates a key generation has been superseded and retired.
	ErrKeyRetired = errors.New("keyring: key generation retired")

	// ErrReissueRequired indicates an envelope signed by a retired sender key arrived
	// after cutoff without prior local verification and must be reissued.
	ErrReissueRequired = errors.New("keyring: retired sender key requires reissue")

	// ErrGraceWindowDisabled indicates an old recipient key was used without an
	// explicitly configured recipient grace window.
	ErrGraceWindowDisabled = errors.New("keyring: recipient grace window not enabled")

	// ErrGraceWindowExpired indicates the bounded grace window for an old recipient key has elapsed.
	ErrGraceWindowExpired = errors.New("keyring: recipient grace window expired")

	// ErrKeyNotYetActive indicates the target key generation's activation timestamp has not been reached.
	ErrKeyNotYetActive = errors.New("keyring: key generation not yet active")

	// ErrNeedsTrustRefresh indicates local trust metadata is too stale for a sensitive operation.
	ErrNeedsTrustRefresh = errors.New("keyring: needs trust refresh")

	// ErrDecisionInvalidated indicates a pending decision is no longer valid due to
	// key revocation, re-pin requirement, or stale trust.
	ErrDecisionInvalidated = errors.New("keyring: pending decision invalidated")

	// ErrRollbackDetected indicates a mismatch or regression between keyring state
	// and the external rollback-detection checkpoint.
	ErrRollbackDetected = errors.New("keyring: rollback or state tampering detected")

	// ErrClockRollback indicates the current clock moved backwards behind the recorded high-water mark.
	ErrClockRollback = errors.New("keyring: clock rollback detected")

	// ErrInvalidPolicy indicates invalid grace-window, trust-age, or checkpoint configuration.
	ErrInvalidPolicy = errors.New("keyring: invalid policy configuration")
)
