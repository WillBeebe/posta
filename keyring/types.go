package keyring

import (
	"time"

	"github.com/WillBeebe/posta"
)

const (
	// KeyringSchema identifies the serialized managed keyring state format.
	KeyringSchema = "posta/keyring/v1"

	// ContactSchema identifies serialized per-contact keyring records.
	ContactSchema = "posta/keyring-contact/v1"

	// RotationStatementSchema identifies signed key-rotation statements.
	RotationStatementSchema = "posta/key-rotation/v1"

	// RevocationRecordSchema identifies recorded key-revocation entries.
	RevocationRecordSchema = "posta/key-revocation/v1"

	// CheckpointSchema identifies external rollback-detection checkpoints.
	CheckpointSchema = "posta/keyring-checkpoint/v1"

	// VerifiedReceiptSchema identifies locally observed pre-cutoff verification records.
	VerifiedReceiptSchema = "posta/verified-receipt/v1"

	// DefaultMaxTrustAge is the default trust freshness ceiling for sensitive operations.
	DefaultMaxTrustAge = 24 * time.Hour

	// DefaultMaxGraceWindow caps explicitly configured local recipient grace periods.
	DefaultMaxGraceWindow = 7 * 24 * time.Hour

	// DefaultMaxRotationOverlap caps the RetiresAt - ActivatedAt overlap on a rotation statement.
	DefaultMaxRotationOverlap = 30 * 24 * time.Hour
)

// GenerationStatus represents the lifecycle state of a contact's key generation.
type GenerationStatus string

const (
	StatusPending GenerationStatus = "pending"
	StatusActive  GenerationStatus = "active"
	StatusRetired GenerationStatus = "retired"
	StatusRevoked GenerationStatus = "revoked"
)

// Operation identifies a trust-checked operation for freshness and revocation gating.
type Operation string

const (
	OpSend            Operation = "send"
	OpReceipt         Operation = "receipt"
	OpOpen            Operation = "open"
	OpContinue        Operation = "continue"
	OpPendingDecision Operation = "pending_decision"
)

// Options configures a managed keyring Store.
type Options struct {
	// Clock optionally supplies the current UTC time; defaults to time.Now().UTC().
	Clock func() time.Time

	// DefaultMaxTrustAge sets the maximum trust age before surfacing NeedsTrustRefresh.
	// When zero, DefaultMaxTrustAge (24h) is used.
	DefaultMaxTrustAge time.Duration

	// MaxGraceWindow bounds the maximum allowed explicit recipient grace window.
	// When zero, DefaultMaxGraceWindow (7d) is used.
	MaxGraceWindow time.Duration

	// MaxRotationOverlap bounds RetiresAt - ActivatedAt on accepted rotation statements.
	// When zero, DefaultMaxRotationOverlap (30d) is used.
	MaxRotationOverlap time.Duration
}

// OperatorConfirmation binds an explicit operator approval to a specific contact,
// fingerprint transition, and monotonic generation.
type OperatorConfirmation struct {
	Confirmed          bool      `json:"confirmed"`
	OperatorID         string    `json:"operator_id"`
	ConfirmedAt        time.Time `json:"confirmed_at"`
	ExpectedContactID  string    `json:"expected_contact_id"`
	ExpectedOldFP      string    `json:"expected_old_fp,omitempty"`
	ExpectedNewFP      string    `json:"expected_new_fp,omitempty"`
	ExpectedGeneration uint64    `json:"expected_generation"`
	Note               string    `json:"note,omitempty"`
}

// TrustRefresh records an explicit local trust refresh event for a contact.
type TrustRefresh struct {
	RefreshedAt time.Time `json:"refreshed_at,omitempty"`
	Source      string    `json:"source"`
	OperatorID  string    `json:"operator_id,omitempty"`
	Note        string    `json:"note,omitempty"`
}

// GenerationRecord represents one immutable key generation in a contact's public history.
type GenerationRecord struct {
	Generation           uint64                `json:"generation"`
	Public               posta.PublicIdentity  `json:"public"`
	Status               GenerationStatus      `json:"status"`
	Source               string                `json:"source"`
	OutOfBandMethod      string                `json:"out_of_band_method,omitempty"`
	ActivatedAt          time.Time             `json:"activated_at"`
	RetiresAt            time.Time             `json:"retires_at,omitempty"`
	SupersededAt         *time.Time            `json:"superseded_at,omitempty"`
	RevokedAt            *time.Time            `json:"revoked_at,omitempty"`
	RevokedBy            string                `json:"revoked_by,omitempty"`
	RevocationReason     string                `json:"revocation_reason,omitempty"`
	StatementDigest      string                `json:"statement_digest,omitempty"`
	OperatorConfirmation *OperatorConfirmation `json:"operator_confirmation,omitempty"`
}

// RotationStatement is a versioned, dual-signed transition from OldGeneration to NewGeneration.
type RotationStatement struct {
	Schema         string               `json:"schema"`
	ContactID      string               `json:"contact_id"`
	OldGeneration  uint64               `json:"old_generation"`
	NewGeneration  uint64               `json:"new_generation"`
	OldFingerprint string               `json:"old_fingerprint"`
	NewFingerprint string               `json:"new_fingerprint"`
	NewPublic      posta.PublicIdentity `json:"new_public"`
	IssuedAt       time.Time            `json:"issued_at"`
	ActivatedAt    time.Time            `json:"activated_at"`
	RetiresAt      time.Time            `json:"retires_at"`
	OldSignature   string               `json:"old_signature"`
	NewSignature   string               `json:"new_signature"`
}

// RotationOptions specifies parameters when constructing a signed RotationStatement.
type RotationOptions struct {
	OldGeneration      uint64
	NewGeneration      uint64
	IssuedAt           time.Time
	ActivatedAt        time.Time
	RetiresAt          time.Time
	MaxRotationOverlap time.Duration
}

// RevocationRequest revokes a specific generation of a contact.
type RevocationRequest struct {
	ContactID         string
	Generation        uint64
	Reason            string
	RevokedAt         time.Time
	CascadeSubsequent bool
	Confirmation      OperatorConfirmation
}

// RevocationRecord is the durable audit record written to public history upon revocation.
type RevocationRecord struct {
	Schema            string               `json:"schema"`
	ContactID         string               `json:"contact_id"`
	Generation        uint64               `json:"generation"`
	Fingerprint       string               `json:"fingerprint"`
	Reason            string               `json:"reason"`
	RevokedAt         time.Time            `json:"revoked_at"`
	CascadeSubsequent bool                 `json:"cascade_subsequent,omitempty"`
	Confirmation      OperatorConfirmation `json:"confirmation"`
}

// RepinRequest restores trust for a contact after compromise via explicit out-of-band verification.
type RepinRequest struct {
	NewPublic       posta.PublicIdentity
	OutOfBandMethod string
	RepinnedAt      time.Time
	Confirmation    OperatorConfirmation
}

// MigrateOptions configures one-time migration from a legacy PinStore.
type MigrateOptions struct {
	DryRun     bool
	OperatorID string
	Note       string
	Now        time.Time
}

// MigrationEntry summarizes one legacy pin during migration or dry-run reporting.
type MigrationEntry struct {
	ContactID     string `json:"contact_id"`
	Fingerprint   string `json:"fingerprint"`
	Ed25519Public string `json:"ed25519_public"`
	X25519Public  string `json:"x25519_public"`
	Generation    uint64 `json:"generation"`
	Action        string `json:"action"`
	ExistingFP    string `json:"existing_fingerprint,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// MigrationReport summarizes a dry-run or executed legacy PinStore migration.
type MigrationReport struct {
	DryRun          bool             `json:"dry_run"`
	AlreadyMigrated bool             `json:"already_migrated"`
	MigratedAt      time.Time        `json:"migrated_at,omitempty"`
	TotalLegacyPins int              `json:"total_legacy_pins"`
	ImportedCount   int              `json:"imported_count"`
	SkippedCount    int              `json:"skipped_count"`
	ConflictCount   int              `json:"conflict_count"`
	Entries         []MigrationEntry `json:"entries"`
}

// CheckOptions configures trust freshness and timing checks.
type CheckOptions struct {
	Now         time.Time
	MaxTrustAge time.Duration
	Operation   Operation
}

// FreshnessStatus describes whether a contact's local trust information is fresh.
type FreshnessStatus struct {
	ContactID          string        `json:"contact_id"`
	LastTrustRefreshAt time.Time     `json:"last_trust_refresh_at"`
	CheckedAt          time.Time     `json:"checked_at"`
	TrustAge           time.Duration `json:"trust_age"`
	MaxTrustAge        time.Duration `json:"max_trust_age"`
	NeedsTrustRefresh  bool          `json:"needs_trust_refresh"`
	StatusLabel        string        `json:"status_label"`
}

// ContactStatus summarizes the current trust and lifecycle state of a managed contact.
type ContactStatus struct {
	ContactID          string             `json:"contact_id"`
	HasActive          bool               `json:"has_active"`
	ActiveGeneration   uint64             `json:"active_generation,omitempty"`
	ActiveFingerprint  string             `json:"active_fingerprint,omitempty"`
	RequiresRePin      bool               `json:"requires_repin"`
	NeedsTrustRefresh  bool               `json:"needs_trust_refresh"`
	StatusLabel        string             `json:"status_label"`
	LastTrustRefreshAt time.Time          `json:"last_trust_refresh_at"`
	TrustAge           time.Duration      `json:"trust_age"`
	MaxTrustAge        time.Duration      `json:"max_trust_age"`
	Generations        []GenerationRecord `json:"generations"`
}

// KeySelection is the active key returned for outbound sends.
type KeySelection struct {
	ContactID          string               `json:"contact_id"`
	Generation         uint64               `json:"generation"`
	Public             posta.PublicIdentity `json:"public"`
	Fingerprint        string               `json:"fingerprint"`
	ActivatedAt        time.Time            `json:"activated_at"`
	LastTrustRefreshAt time.Time            `json:"last_trust_refresh_at"`
	NeedsTrustRefresh  bool                 `json:"needs_trust_refresh"`
	StatusLabel        string               `json:"status_label,omitempty"`
}

// RecipientCheckOptions configures local old-recipient key grace checking.
type RecipientCheckOptions struct {
	Now         time.Time
	GraceWindow time.Duration
	MaxTrustAge time.Duration
	Operation   Operation
}

// RecipientKeyDecision reports whether a local recipient key generation is authorized.
type RecipientKeyDecision struct {
	Allowed            bool                 `json:"allowed"`
	ContactID          string               `json:"contact_id"`
	Generation         uint64               `json:"generation"`
	Public             posta.PublicIdentity `json:"public"`
	Status             GenerationStatus     `json:"status"`
	InGraceWindow      bool                 `json:"in_grace_window"`
	GraceExpiresAt     time.Time            `json:"grace_expires_at,omitempty"`
	NeedsTrustRefresh  bool                 `json:"needs_trust_refresh"`
	StatusLabel        string               `json:"status_label,omitempty"`
	Reason             string               `json:"reason,omitempty"`
}

// SenderCheckOptions configures retired/active sender key verification.
// Callers MUST NOT populate LocallyVerifiedAt from sender-provided envelope timestamps.
type SenderCheckOptions struct {
	Now               time.Time
	EnvelopeDigest    string
	LocallyVerifiedAt time.Time
	MaxTrustAge       time.Duration
	Operation         Operation
}

// SenderKeyDecision reports whether a sender key generation is authorized.
type SenderKeyDecision struct {
	Allowed            bool                 `json:"allowed"`
	ContactID          string               `json:"contact_id"`
	Generation         uint64               `json:"generation"`
	Public             posta.PublicIdentity `json:"public"`
	Status             GenerationStatus     `json:"status"`
	PreCutoffVerified  bool                 `json:"pre_cutoff_verified"`
	VerifiedAt         time.Time            `json:"verified_at,omitempty"`
	CutoffAt           time.Time            `json:"cutoff_at,omitempty"`
	RequiresReissue    bool                 `json:"requires_reissue"`
	NeedsTrustRefresh  bool                 `json:"needs_trust_refresh"`
	StatusLabel        string               `json:"status_label,omitempty"`
	Reason             string               `json:"reason,omitempty"`
}

// PendingDecisionStatus describes whether a pending decision bound to a contact
// generation remains valid.
type PendingDecisionStatus struct {
	Valid              bool             `json:"valid"`
	ContactID          string           `json:"contact_id"`
	Generation         uint64           `json:"generation"`
	Fingerprint        string           `json:"fingerprint"`
	Status             GenerationStatus `json:"status"`
	RequiresRePin      bool             `json:"requires_repin"`
	NeedsTrustRefresh  bool             `json:"needs_trust_refresh"`
	StatusLabel        string           `json:"status_label,omitempty"`
	Reason             string           `json:"reason,omitempty"`
}

// OpenEnvelopeOptions combines keyring trust checks with posta.OpenOptions.
type OpenEnvelopeOptions struct {
	Now                  time.Time
	RecipientGraceWindow time.Duration
	LocallyVerifiedAt    time.Time
	MaxTrustAge          time.Duration
	OpenOptions          posta.OpenOptions
}

// OpenedEnvelopeResult returns the decrypted invitation along with sender and recipient
// keyring authorization decisions.
type OpenedEnvelopeResult struct {
	Opened    *posta.OpenedInvitation `json:"opened"`
	Sender    SenderKeyDecision       `json:"sender"`
	Recipient RecipientKeyDecision    `json:"recipient"`
}

// ContactCheckpoint stores per-contact monotonic rollback-detection watermarks.
type ContactCheckpoint struct {
	HighestGeneration  uint64    `json:"highest_generation"`
	ActiveGeneration   uint64    `json:"active_generation"`
	HasActive          bool      `json:"has_active"`
	ActiveFingerprint  string    `json:"active_fingerprint,omitempty"`
	LatestFingerprint  string    `json:"latest_fingerprint"`
	RequiresRePin      bool      `json:"requires_repin"`
	RevokedGenerations []uint64  `json:"revoked_generations,omitempty"`
	LastTrustRefreshAt time.Time `json:"last_trust_refresh_at"`
}

// Checkpoint is the external rollback-detection state stored outside restorable keyring state.
type Checkpoint struct {
	Schema              string                       `json:"schema"`
	StateSeq            uint64                       `json:"state_seq"`
	StateDigest         string                       `json:"state_digest"`
	PrevStateDigest     string                       `json:"prev_state_digest,omitempty"`
	LegacyMigrationDone bool                         `json:"legacy_migration_done"`
	HighWaterTime       time.Time                    `json:"high_water_time"`
	UpdatedAt           time.Time                    `json:"updated_at"`
	Contacts            map[string]ContactCheckpoint `json:"contacts"`
}

type contactRecord struct {
	Schema             string             `json:"schema"`
	ContactID          string             `json:"contact_id"`
	RequiresRePin      bool               `json:"requires_repin"`
	LastTrustRefreshAt time.Time          `json:"last_trust_refresh_at"`
	Generations        []GenerationRecord `json:"generations"`
}

type keyringState struct {
	Schema               string                    `json:"schema"`
	StateSeq             uint64                    `json:"state_seq"`
	StateDigest          string                    `json:"state_digest"`
	PrevStateDigest      string                    `json:"prev_state_digest,omitempty"`
	LegacyMigrationDone  bool                      `json:"legacy_migration_done"`
	LegacyMigratedAt     *time.Time                `json:"legacy_migrated_at,omitempty"`
	LegacyMigrationCount int                       `json:"legacy_migration_count,omitempty"`
	HighWaterTime        time.Time                 `json:"high_water_time"`
	UpdatedAt            time.Time                 `json:"updated_at"`
	Contacts             map[string]*contactRecord `json:"contacts"`
}

type verifiedReceipt struct {
	Schema            string    `json:"schema"`
	ContactID         string    `json:"contact_id"`
	Generation        uint64    `json:"generation"`
	Fingerprint       string    `json:"fingerprint"`
	EnvelopeDigest    string    `json:"envelope_digest"`
	LocallyVerifiedAt time.Time `json:"locally_verified_at"`
}
