package posta

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// MaxInvitationBytes bounds serialized structured invitation size to prevent
	// smuggling transcripts or large opaque blobs into the mailbox.
	MaxInvitationBytes = 16 * 1024

	// MaxSummaryRunes limits Invitation.Summary to a crisp single-line description.
	MaxSummaryRunes = 280

	// MaxScopeEntries limits the number of scoped paths/targets per invitation.
	MaxScopeEntries = 32

	// MaxArtifactDigestEntries limits attached artifact digest references.
	MaxArtifactDigestEntries = 16

	// MaxConstraintEntries limits structured key/value constraints.
	MaxConstraintEntries = 16

	maxFieldRunes = 256
)

var allowedActions = map[string]struct{}{
	"attest":    {},
	"audit":     {},
	"handoff":   {},
	"implement": {},
	"review":    {},
	"triage":    {},
	"verify":    {},
}

var forbiddenTranscriptTokens = []string{
	"transcript",
	"chat_history",
	"chatlog",
	"conversation",
	"dialogue",
	"messages",
	"prompt_log",
	"speech",
	"utterance",
}

// Invitation is a strictly structured, opt-in work invitation payload (frozen
// posta/invitation/v1 contract). Posta intentionally disallows conversation
// transcripts and free-form Comlink speech logs. Workflow routing uses
// allowlisted versioned tags in Constraints["profile"] rather than new top-level fields.
type Invitation struct {
	Schema          string            `json:"schema"`
	InvitationID    string            `json:"invitation_id"`
	WorkRef         string            `json:"work_ref"`
	Action          string            `json:"action"`
	Scope           []string          `json:"scope,omitempty"`
	Summary         string            `json:"summary"`
	ArtifactDigests map[string]string `json:"artifact_digests,omitempty"`
	ReplyMailbox    string            `json:"reply_mailbox,omitempty"`
	Constraints     map[string]string `json:"constraints,omitempty"`
}

// NewInvitationID returns a random, filename-safe invitation identifier.
func NewInvitationID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("posta: generate invitation id: %w", err)
	}
	return "inv-" + hex.EncodeToString(b[:]), nil
}

// Validate enforces structural bounds and posta's no-transcript-capture invariant.
func (inv Invitation) Validate() error {
	if inv.Schema != InvitationSchema {
		return fmt.Errorf("%w: unsupported schema %q", ErrInvalidInvitation, inv.Schema)
	}
	if err := validateSafeID(inv.InvitationID); err != nil {
		return fmt.Errorf("%w: invitation_id: %v", ErrInvalidInvitation, err)
	}
	if err := validateSingleLineField("work_ref", inv.WorkRef, true, maxFieldRunes); err != nil {
		return err
	}
	if _, ok := allowedActions[inv.Action]; !ok {
		return fmt.Errorf("%w: unsupported action %q", ErrInvalidInvitation, inv.Action)
	}
	if err := validateSingleLineField("summary", inv.Summary, true, MaxSummaryRunes); err != nil {
		return err
	}
	if err := validateSingleLineField("reply_mailbox", inv.ReplyMailbox, false, maxFieldRunes); err != nil {
		return err
	}

	if len(inv.Scope) > MaxScopeEntries {
		return fmt.Errorf("%w: too many scope entries (%d > %d)", ErrInvalidInvitation, len(inv.Scope), MaxScopeEntries)
	}
	for i, s := range inv.Scope {
		if err := validateSingleLineField(fmt.Sprintf("scope[%d]", i), s, true, maxFieldRunes); err != nil {
			return err
		}
	}

	if len(inv.ArtifactDigests) > MaxArtifactDigestEntries {
		return fmt.Errorf("%w: too many artifact_digests (%d > %d)", ErrInvalidInvitation, len(inv.ArtifactDigests), MaxArtifactDigestEntries)
	}
	for k, v := range inv.ArtifactDigests {
		if err := validateSafeID(k); err != nil {
			return fmt.Errorf("%w: artifact_digests key %q: %v", ErrInvalidInvitation, k, err)
		}
		if err := validateSHA256Digest(v); err != nil {
			return fmt.Errorf("%w: artifact_digests[%q]: %v", ErrInvalidInvitation, k, err)
		}
	}

	if len(inv.Constraints) > MaxConstraintEntries {
		return fmt.Errorf("%w: too many constraints (%d > %d)", ErrInvalidInvitation, len(inv.Constraints), MaxConstraintEntries)
	}
	for k, v := range inv.Constraints {
		if err := validateSafeID(k); err != nil {
			return fmt.Errorf("%w: constraints key %q: %v", ErrInvalidInvitation, k, err)
		}
		if looksLikeTranscriptKey(k) {
			return fmt.Errorf("%w: forbidden constraint key %q", ErrTranscriptDisallowed, k)
		}
		if err := validateSingleLineField(fmt.Sprintf("constraints[%q]", k), v, true, maxFieldRunes); err != nil {
			return err
		}
	}

	return nil
}

// MarshalInvitation validates and encodes an Invitation to compact JSON.
func MarshalInvitation(inv Invitation) ([]byte, error) {
	if inv.Schema == "" {
		inv.Schema = InvitationSchema
	}
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return nil, fmt.Errorf("posta: marshal invitation: %w", err)
	}
	if len(data) > MaxInvitationBytes {
		return nil, fmt.Errorf("%w: serialized payload exceeds %d bytes", ErrInvalidInvitation, MaxInvitationBytes)
	}
	return data, nil
}

// UnmarshalInvitation strictly decodes and validates an Invitation payload,
// rejecting unknown fields (including smuggled transcript fields) and oversized data.
func UnmarshalInvitation(data []byte) (Invitation, error) {
	if len(data) == 0 {
		return Invitation{}, fmt.Errorf("%w: empty payload", ErrInvalidInvitation)
	}
	if len(data) > MaxInvitationBytes {
		return Invitation{}, fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidInvitation, MaxInvitationBytes)
	}
	var inv Invitation
	if err := decodeStrictJSON(data, &inv); err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "unknown field") {
			for _, tok := range forbiddenTranscriptTokens {
				if strings.Contains(lower, tok) {
					return Invitation{}, fmt.Errorf("%w: %v", ErrTranscriptDisallowed, err)
				}
			}
		}
		return Invitation{}, fmt.Errorf("%w: %v", ErrInvalidInvitation, err)
	}
	if err := inv.Validate(); err != nil {
		return Invitation{}, err
	}
	return inv, nil
}

func validateSingleLineField(name, val string, required bool, maxRunes int) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		if required {
			return fmt.Errorf("%w: %s is required", ErrInvalidInvitation, name)
		}
		return nil
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("%w: %s must be single-line without control newlines or NUL", ErrTranscriptDisallowed, name)
	}
	if utf8.RuneCountInString(val) > maxRunes {
		return fmt.Errorf("%w: %s exceeds %d characters", ErrInvalidInvitation, name, maxRunes)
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

func validateCanonicalSHA256Digest(v string) error {
	if err := validateSHA256Digest(v); err != nil {
		return err
	}
	hexPart := strings.TrimPrefix(v, "sha256:")
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("sha256 hex digest must be lowercase")
		}
	}
	return nil
}

func looksLikeTranscriptKey(key string) bool {
	lower := strings.ToLower(key)
	for _, tok := range forbiddenTranscriptTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}
