package posta

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	mailboxMetadataFile = "mailbox.json"
	mailboxSchema       = "posta/mailbox/v1"
	inboxDirName        = "inbox"
	replayDirName       = "replay"
	envelopeFileSuffix  = ".posta.json"
)

// Mailbox is an opt-in local filesystem store-and-forward directory for sealed
// work invitations. It enforces atomic no-overwrite deposits and persistent
// replay suppression across process restarts without storing plaintext payloads.
type Mailbox struct {
	dir   string
	clock func() time.Time
}

// MailboxMetadata records static opt-in metadata for a local mailbox directory.
type MailboxMetadata struct {
	Schema            string `json:"schema"`
	CreatedAt         string `json:"created_at"`
	TranscriptCapture bool   `json:"transcript_capture"`
}

// EnvelopeSummary describes a sealed envelope currently stored in the mailbox
// without decrypting its payload.
type EnvelopeSummary struct {
	EnvelopeID     string    `json:"envelope_id"`
	EnvelopeDigest string    `json:"envelope_digest"`
	SenderID       string    `json:"sender_id"`
	RecipientID    string    `json:"recipient_id"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	Opened         bool      `json:"opened"`
	Expired        bool      `json:"expired"`
}

type replayRecord struct {
	EnvelopeID     string `json:"envelope_id"`
	EnvelopeDigest string `json:"envelope_digest"`
	OpenedAt       string `json:"opened_at"`
	ExpiresAt      string `json:"expires_at"`
}

// OpenMailbox opens (or initializes) an opt-in local mailbox directory.
func OpenMailbox(dir string) (*Mailbox, error) {
	return OpenMailboxWithClock(dir, nil)
}

// OpenMailboxWithClock opens (or initializes) an opt-in local mailbox directory
// with an optional custom UTC clock for deterministic expiry testing.
func OpenMailboxWithClock(dir string, clock func() time.Time) (*Mailbox, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty mailbox directory", ErrInvalidEnvelope)
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	if err := os.MkdirAll(filepath.Join(dir, inboxDirName), 0o700); err != nil {
		return nil, fmt.Errorf("posta: create mailbox inbox dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, replayDirName), 0o700); err != nil {
		return nil, fmt.Errorf("posta: create mailbox replay dir: %w", err)
	}

	metaPath := filepath.Join(dir, mailboxMetadataFile)
	if _, err := os.Stat(metaPath); errors.Is(err, os.ErrNotExist) {
		meta := MailboxMetadata{
			Schema:            mailboxSchema,
			CreatedAt:         clock().UTC().Format(time.RFC3339Nano),
			TranscriptCapture: false,
		}
		raw, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("posta: marshal mailbox metadata: %w", err)
		}
		raw = append(raw, '\n')
		if err := writeFileAtomic(metaPath, raw, 0o600, false); err != nil && !errors.Is(err, ErrAlreadyExists) {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("posta: stat mailbox metadata: %w", err)
	}

	return &Mailbox{dir: dir, clock: clock}, nil
}

// Dir returns the root filesystem path of the local mailbox.
func (m *Mailbox) Dir() string {
	return m.dir
}

// Deposit validates and atomically stores env in the mailbox inbox without
// overwriting any existing envelope with the same ID. Already-expired or
// previously replayed envelopes are rejected.
func (m *Mailbox) Deposit(env *Envelope) (string, error) {
	parsed, err := parseEnvelope(env)
	if err != nil {
		return "", err
	}
	now := m.now()
	if !now.Before(parsed.expiresAt) {
		return "", fmt.Errorf("%w: refusing to deposit expired envelope %q", ErrExpired, env.EnvelopeID)
	}

	digest, err := env.Digest()
	if err != nil {
		return "", err
	}

	replayed, err := m.isReplayed(env.EnvelopeID, digest)
	if err != nil {
		return "", err
	}
	if replayed {
		return "", fmt.Errorf("%w: envelope %q already opened previously", ErrReplay, env.EnvelopeID)
	}

	data, err := MarshalEnvelope(env)
	if err != nil {
		return "", err
	}

	target := m.envelopePath(env.EnvelopeID)
	if err := writeFileAtomic(target, data, 0o600, false); err != nil {
		return "", err
	}
	return target, nil
}

// DepositInvitation seals inv from sender to recipient and atomically deposits
// the resulting envelope into the mailbox.
func (m *Mailbox) DepositInvitation(sender *PrivateIdentity, recipient PublicIdentity, inv Invitation, opts SealOptions) (*Envelope, string, error) {
	if opts.Now.IsZero() {
		opts.Now = m.now()
	}
	env, err := Seal(sender, recipient, inv, opts)
	if err != nil {
		return nil, "", err
	}
	path, err := m.Deposit(env)
	if err != nil {
		return nil, "", err
	}
	return env, path, nil
}

// ReadEnvelope loads and structurally validates a stored envelope by ID without decrypting it.
func (m *Mailbox) ReadEnvelope(envelopeID string) (*Envelope, error) {
	if err := validateSafeID(envelopeID); err != nil {
		return nil, fmt.Errorf("%w: envelope_id: %v", ErrInvalidEnvelope, err)
	}
	path := m.envelopePath(envelopeID)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, envelopeID)
		}
		return nil, fmt.Errorf("posta: read envelope: %w", err)
	}
	env, err := UnmarshalEnvelope(data)
	if err != nil {
		return nil, err
	}
	if env.EnvelopeID != envelopeID {
		return nil, fmt.Errorf("%w: filename id %q does not match envelope_id %q",
			ErrInvalidEnvelope, envelopeID, env.EnvelopeID)
	}
	return env, nil
}

// Open verifies, decrypts, and atomically records replay suppression for envelopeID.
// Failed verification (wrong recipient, invalid signature, tamper, expiry) does NOT
// mark the envelope as replayed so attackers cannot poison legitimate delivery.
func (m *Mailbox) Open(envelopeID string, recipient *PrivateIdentity, pinnedSender PublicIdentity, opts OpenOptions) (*OpenedInvitation, error) {
	env, err := m.ReadEnvelope(envelopeID)
	if err != nil {
		return nil, err
	}

	digest, err := env.Digest()
	if err != nil {
		return nil, err
	}

	// Fast-fail if this envelope was already opened in this or a prior session.
	replayed, err := m.isReplayed(env.EnvelopeID, digest)
	if err != nil {
		return nil, err
	}
	if replayed {
		return nil, fmt.Errorf("%w: envelope %q", ErrReplay, env.EnvelopeID)
	}

	if opts.Now.IsZero() {
		opts.Now = m.now()
	}

	opened, err := Open(env, recipient, pinnedSender, opts)
	if err != nil {
		return nil, err
	}

	// Atomically claim replay markers ONLY after full cryptographic verification succeeds.
	if err := m.claimReplay(opened.EnvelopeID, opened.EnvelopeDigest, opts.Now.UTC(), opened.ExpiresAt); err != nil {
		return nil, err
	}

	return opened, nil
}

// OpenWithPinStore resolves the sender's separately pinned PublicIdentity from pins
// using the envelope's sender_id, then verifies and opens the envelope.
func (m *Mailbox) OpenWithPinStore(envelopeID string, recipient *PrivateIdentity, pins *PinStore, opts OpenOptions) (*OpenedInvitation, error) {
	if pins == nil {
		return nil, fmt.Errorf("%w: nil pin store", ErrPinNotFound)
	}
	env, err := m.ReadEnvelope(envelopeID)
	if err != nil {
		return nil, err
	}
	pinnedSender, err := pins.Lookup(env.SenderID)
	if err != nil {
		return nil, err
	}
	return m.Open(envelopeID, recipient, pinnedSender, opts)
}

// List returns metadata summaries for all envelopes stored in the mailbox inbox.
func (m *Mailbox) List() ([]EnvelopeSummary, error) {
	inboxDir := filepath.Join(m.dir, inboxDirName)
	entries, err := os.ReadDir(inboxDir)
	if err != nil {
		return nil, fmt.Errorf("posta: list inbox: %w", err)
	}

	now := m.now()
	var summaries []EnvelopeSummary
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, envelopeFileSuffix) {
			continue
		}
		envelopeID := strings.TrimSuffix(name, envelopeFileSuffix)
		env, err := m.ReadEnvelope(envelopeID)
		if err != nil {
			return nil, fmt.Errorf("posta: inspect %s: %w", name, err)
		}
		parsed, err := parseEnvelope(env)
		if err != nil {
			return nil, err
		}
		digest, err := env.Digest()
		if err != nil {
			return nil, err
		}
		opened, err := m.isReplayed(env.EnvelopeID, digest)
		if err != nil {
			return nil, err
		}
		summaries = append(summaries, EnvelopeSummary{
			EnvelopeID:     env.EnvelopeID,
			EnvelopeDigest: digest,
			SenderID:       env.SenderID,
			RecipientID:    env.RecipientID,
			CreatedAt:      parsed.createdAt,
			ExpiresAt:      parsed.expiresAt,
			Opened:         opened,
			Expired:        !now.Before(parsed.expiresAt),
		})
	}

	sort.Slice(summaries, func(i, j int) bool {
		if !summaries[i].CreatedAt.Equal(summaries[j].CreatedAt) {
			return summaries[i].CreatedAt.Before(summaries[j].CreatedAt)
		}
		return summaries[i].EnvelopeID < summaries[j].EnvelopeID
	})
	return summaries, nil
}

// IsReplayed reports whether envelopeID has already been opened and recorded in the replay ledger.
func (m *Mailbox) IsReplayed(envelopeID string) (bool, error) {
	if err := validateSafeID(envelopeID); err != nil {
		return false, fmt.Errorf("%w: envelope_id: %v", ErrInvalidEnvelope, err)
	}
	return fileExists(m.replayIDPath(envelopeID))
}

func (m *Mailbox) now() time.Time {
	return m.clock().UTC()
}

func (m *Mailbox) envelopePath(envelopeID string) string {
	return filepath.Join(m.dir, inboxDirName, envelopeID+envelopeFileSuffix)
}

func (m *Mailbox) replayIDPath(envelopeID string) string {
	return filepath.Join(m.dir, replayDirName, "id-"+envelopeID+".seen")
}

func (m *Mailbox) replayDigestPath(digest string) string {
	hexPart := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(m.dir, replayDirName, "sha-"+hexPart+".seen")
}

func (m *Mailbox) isReplayed(envelopeID, digest string) (bool, error) {
	byID, err := fileExists(m.replayIDPath(envelopeID))
	if err != nil {
		return false, err
	}
	if byID {
		return true, nil
	}
	return fileExists(m.replayDigestPath(digest))
}

func (m *Mailbox) claimReplay(envelopeID, digest string, openedAt, expiresAt time.Time) error {
	rec := replayRecord{
		EnvelopeID:     envelopeID,
		EnvelopeDigest: digest,
		OpenedAt:       openedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:      expiresAt.UTC().Format(time.RFC3339Nano),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("posta: marshal replay record: %w", err)
	}
	data = append(data, '\n')

	if err := writeFileAtomic(m.replayIDPath(envelopeID), data, 0o600, false); err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			return fmt.Errorf("%w: envelope %q", ErrReplay, envelopeID)
		}
		return err
	}
	if err := writeFileAtomic(m.replayDigestPath(digest), data, 0o600, false); err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			return fmt.Errorf("%w: digest %s", ErrReplay, digest)
		}
		return err
	}
	return nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("posta: stat %s: %w", filepath.Base(path), err)
}
