package keyring

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/WillBeebe/posta"
)

// MigrateFromPinStore performs a dry-run report or a one-time import of public
// identities from a legacy immutable PinStore into generation 0 of the managed keyring.
// Legacy PinStore files are strictly read-only during migration and never overwritten.
func (s *Store) MigrateFromPinStore(pins *posta.PinStore, opts MigrateOptions) (MigrationReport, error) {
	if pins == nil {
		return MigrationReport{}, fmt.Errorf("%w: nil legacy pin store", ErrInvalidKeyring)
	}
	legacyPins, err := pins.List()
	if err != nil {
		return MigrationReport{}, fmt.Errorf("keyring: list legacy pins: %w", err)
	}

	var st *keyringState
	if opts.DryRun {
		s.mu.RLock()
		defer s.mu.RUnlock()
		loaded, _, _, err := s.loadAndVerifyFromDisk()
		if err != nil {
			return MigrationReport{}, err
		}
		st = loaded
	} else {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err := s.loadAndVerifyLocked(); err != nil {
			return MigrationReport{}, err
		}
		st = s.state
	}

	now := s.resolveNow(opts.Now)

	if !opts.DryRun && st.LegacyMigrationDone {
		return MigrationReport{AlreadyMigrated: true}, ErrMigrationAlreadyDone
	}

	report := MigrationReport{
		DryRun:          opts.DryRun,
		AlreadyMigrated: st.LegacyMigrationDone,
		TotalLegacyPins: len(legacyPins),
		Entries:         make([]MigrationEntry, 0, len(legacyPins)),
	}

	var toImport []posta.PublicIdentity
	for _, pub := range legacyPins {
		if err := validatePublicIdentityFull(pub); err != nil {
			return MigrationReport{}, fmt.Errorf("keyring: invalid legacy pin %q: %w", pub.ID, err)
		}
		entry := MigrationEntry{
			ContactID:     pub.ID,
			Fingerprint:   pub.Fingerprint,
			Ed25519Public: pub.Ed25519Public,
			X25519Public:  pub.X25519Public,
			Generation:    0,
		}
		if existing, exists := st.Contacts[pub.ID]; exists {
			latest := existing.Generations[len(existing.Generations)-1]
			if !existing.RequiresRePin && len(existing.Generations) == 1 && existing.Generations[0].Public.Equal(pub) {
				if st.LegacyMigrationDone {
					entry.Action = "already_migrated"
				} else {
					entry.Action = "already_pinned"
				}
				report.SkippedCount++
			} else {
				entry.Action = "conflict"
				entry.ExistingFP = latest.Public.Fingerprint
				entry.Detail = fmt.Sprintf("managed keyring already holds fingerprint %s at generation %d",
					latest.Public.Fingerprint, latest.Generation)
				report.ConflictCount++
			}
		} else {
			if opts.DryRun {
				entry.Action = "import_gen0"
			} else {
				entry.Action = "imported_gen0"
			}
			report.ImportedCount++
			toImport = append(toImport, pub)
		}
		report.Entries = append(report.Entries, entry)
	}

	if opts.DryRun {
		return report, nil
	}
	if report.ConflictCount > 0 {
		return report, fmt.Errorf("%w: %d legacy pin conflict(s) with existing managed keyring",
			ErrPinConflict, report.ConflictCount)
	}
	if err := s.checkClockLocked(now); err != nil {
		return MigrationReport{}, err
	}

	for _, pub := range toImport {
		if err := s.writeHistoryPublicKey(pub.ID, 0, pub); err != nil {
			return MigrationReport{}, err
		}
	}

	next := cloneState(s.state)
	var opConf *OperatorConfirmation
	if strings.TrimSpace(opts.OperatorID) != "" {
		opConf = &OperatorConfirmation{
			Confirmed:          true,
			OperatorID:         strings.TrimSpace(opts.OperatorID),
			ConfirmedAt:        now,
			ExpectedGeneration: 0,
			Note:               opts.Note,
		}
	}

	for _, pub := range toImport {
		var recConf *OperatorConfirmation
		if opConf != nil {
			c := *opConf
			c.ExpectedContactID = pub.ID
			c.ExpectedNewFP = pub.Fingerprint
			recConf = &c
		}
		next.Contacts[pub.ID] = &contactRecord{
			Schema:             ContactSchema,
			ContactID:          pub.ID,
			RequiresRePin:      false,
			LastTrustRefreshAt: now,
			Generations: []GenerationRecord{
				{
					Generation:           0,
					Public:               pub,
					Status:               StatusActive,
					Source:               "migrated_pin_v1",
					ActivatedAt:          now,
					OperatorConfirmation: recConf,
				},
			},
		}
	}

	next.LegacyMigrationDone = true
	migratedAt := now
	next.LegacyMigratedAt = &migratedAt
	next.LegacyMigrationCount = report.ImportedCount
	report.MigratedAt = now

	if err := s.commitStateLocked(next, now); err != nil {
		return MigrationReport{}, err
	}
	return report, nil
}

// PinOutOfBand pins a new contact's generation 0 public identity after explicit operator confirmation.
func (s *Store) PinOutOfBand(pub posta.PublicIdentity, conf OperatorConfirmation, outOfBandMethod string) (GenerationRecord, error) {
	if err := validatePublicIdentityFull(pub); err != nil {
		return GenerationRecord{}, err
	}
	if strings.TrimSpace(outOfBandMethod) == "" || strings.ContainsAny(outOfBandMethod, "\r\n\x00") {
		return GenerationRecord{}, fmt.Errorf("%w: out-of-band verification method is required", ErrOperatorConfirmation)
	}
	if err := validateOperatorConfirmation(conf, pub.ID, "", pub.Fingerprint, 0, false, true); err != nil {
		return GenerationRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return GenerationRecord{}, err
	}
	now := s.now()
	if err := s.checkClockLocked(now); err != nil {
		return GenerationRecord{}, err
	}

	if existing, exists := s.state.Contacts[pub.ID]; exists {
		if existing.RequiresRePin {
			return GenerationRecord{}, fmt.Errorf("%w: contact %q requires RepinOutOfBand", ErrRePinRequired, pub.ID)
		}
		if len(existing.Generations) == 1 && existing.Generations[0].Status == StatusActive && existing.Generations[0].Public.Equal(pub) {
			return cloneGeneration(existing.Generations[0]), nil
		}
		latest := existing.Generations[len(existing.Generations)-1]
		return GenerationRecord{}, fmt.Errorf("%w: contact %q already exists at generation %d (%s)",
			ErrPinConflict, pub.ID, latest.Generation, latest.Public.Fingerprint)
	}

	if err := s.writeHistoryPublicKey(pub.ID, 0, pub); err != nil {
		return GenerationRecord{}, err
	}

	confCopy := conf
	confCopy.ConfirmedAt = conf.ConfirmedAt.UTC()
	rec := GenerationRecord{
		Generation:           0,
		Public:               pub,
		Status:               StatusActive,
		Source:               "pinned_oob",
		OutOfBandMethod:      strings.TrimSpace(outOfBandMethod),
		ActivatedAt:          now,
		OperatorConfirmation: &confCopy,
	}

	next := cloneState(s.state)
	next.Contacts[pub.ID] = &contactRecord{
		Schema:             ContactSchema,
		ContactID:          pub.ID,
		RequiresRePin:      false,
		LastTrustRefreshAt: now,
		Generations:        []GenerationRecord{rec},
	}

	if err := s.commitStateLocked(next, now); err != nil {
		return GenerationRecord{}, err
	}
	return cloneGeneration(rec), nil
}

// ApplyRotation verifies a dual-signed RotationStatement and explicit operator confirmation,
// validates both Ed25519 and X25519 key material, retains public history, and atomically
// publishes the new generation along with the external rollback checkpoint.
func (s *Store) ApplyRotation(stmt *RotationStatement, conf OperatorConfirmation) (GenerationRecord, error) {
	if stmt == nil {
		return GenerationRecord{}, fmt.Errorf("%w: nil rotation statement", ErrInvalidRotation)
	}
	if err := validateSafeID(stmt.ContactID); err != nil {
		return GenerationRecord{}, fmt.Errorf("%w: contact_id: %v", ErrInvalidRotation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return GenerationRecord{}, err
	}
	now := s.now()
	if err := s.checkClockLocked(now); err != nil {
		return GenerationRecord{}, err
	}

	rec, exists := s.state.Contacts[stmt.ContactID]
	if !exists {
		return GenerationRecord{}, fmt.Errorf("%w: %q", ErrPinNotFound, stmt.ContactID)
	}
	if rec.RequiresRePin {
		return GenerationRecord{}, fmt.Errorf("%w: %w: contact %q must be re-pinned out-of-band",
			ErrKeyRevoked, ErrRePinRequired, stmt.ContactID)
	}

	latestIdx := len(rec.Generations) - 1
	latest := rec.Generations[latestIdx]
	if latest.Status == StatusRevoked {
		return GenerationRecord{}, fmt.Errorf("%w: cannot rotate from revoked generation %d",
			ErrKeyRevoked, latest.Generation)
	}
	if stmt.OldGeneration != latest.Generation || stmt.NewGeneration != latest.Generation+1 {
		return GenerationRecord{}, fmt.Errorf("%w: expected %d -> %d, got %d -> %d",
			ErrNonMonotonicGeneration, latest.Generation, latest.Generation+1, stmt.OldGeneration, stmt.NewGeneration)
	}
	if now.Before(latest.ActivatedAt) {
		return GenerationRecord{}, fmt.Errorf("%w: current generation %d activates at %s",
			ErrKeyNotYetActive, latest.Generation, latest.ActivatedAt)
	}

	if err := VerifyRotationStatementWithLimit(stmt, latest.Public, s.opts.MaxRotationOverlap); err != nil {
		return GenerationRecord{}, err
	}
	activatedAt := stmt.ActivatedAt.UTC()
	retiresAt := stmt.RetiresAt.UTC()
	if activatedAt.Before(latest.ActivatedAt) {
		return GenerationRecord{}, fmt.Errorf("%w: new activation %s precedes current generation activation %s",
			ErrInvalidRotation, activatedAt, latest.ActivatedAt)
	}

	for _, prev := range rec.Generations {
		if prev.Status == StatusRevoked && sameKeyMaterial(prev.Public, stmt.NewPublic) {
			return GenerationRecord{}, fmt.Errorf("%w: new key material matches previously revoked generation %d",
				ErrKeyPreviouslyRevoked, prev.Generation)
		}
		if sameKeyMaterial(prev.Public, stmt.NewPublic) {
			return GenerationRecord{}, fmt.Errorf("%w: new key material reuses generation %d",
				ErrInvalidRotation, prev.Generation)
		}
	}

	if err := validateOperatorConfirmation(conf, stmt.ContactID, stmt.OldFingerprint, stmt.NewFingerprint, stmt.NewGeneration, true, true); err != nil {
		return GenerationRecord{}, err
	}

	stmtDigest, err := StatementDigest(stmt)
	if err != nil {
		return GenerationRecord{}, err
	}

	stmtCopy := *stmt
	stmtCopy.IssuedAt = stmt.IssuedAt.UTC()
	stmtCopy.ActivatedAt = activatedAt
	stmtCopy.RetiresAt = retiresAt

	if err := s.writeHistoryPublicKey(stmt.ContactID, stmt.NewGeneration, stmt.NewPublic); err != nil {
		return GenerationRecord{}, err
	}
	if err := s.writeHistoryRotation(stmt.ContactID, stmt.NewGeneration, &stmtCopy); err != nil {
		return GenerationRecord{}, err
	}

	confCopy := conf
	confCopy.ConfirmedAt = conf.ConfirmedAt.UTC()

	newStatus := StatusActive
	oldStatus := StatusRetired
	if activatedAt.After(now) {
		newStatus = StatusPending
		oldStatus = StatusActive
	}

	superseded := activatedAt
	newGen := GenerationRecord{
		Generation:           stmt.NewGeneration,
		Public:               stmt.NewPublic,
		Status:               newStatus,
		Source:               "rotated",
		ActivatedAt:          activatedAt,
		StatementDigest:      stmtDigest,
		OperatorConfirmation: &confCopy,
	}

	next := cloneState(s.state)
	nextRec := next.Contacts[stmt.ContactID]
	nextRec.Generations[latestIdx].Status = oldStatus
	nextRec.Generations[latestIdx].SupersededAt = &superseded
	nextRec.Generations[latestIdx].RetiresAt = retiresAt
	nextRec.Generations = append(nextRec.Generations, newGen)
	nextRec.LastTrustRefreshAt = now

	if err := s.commitStateLocked(next, now); err != nil {
		return GenerationRecord{}, err
	}
	return cloneGeneration(newGen), nil
}

// RevokeGeneration immediately blocks the specified generation (and optionally subsequent
// generations), stopping sends and invalidating pending decisions using that generation.
func (s *Store) RevokeGeneration(req RevocationRequest) (RevocationRecord, error) {
	if err := validateSafeID(req.ContactID); err != nil {
		return RevocationRecord{}, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}
	if strings.TrimSpace(req.Reason) == "" || strings.ContainsAny(req.Reason, "\r\n\x00") {
		return RevocationRecord{}, fmt.Errorf("%w: single-line revocation reason is required", ErrInvalidKeyring)
	}
	if err := validateOperatorConfirmation(req.Confirmation, req.ContactID, "", "", req.Generation, false, false); err != nil {
		return RevocationRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return RevocationRecord{}, err
	}
	now := s.resolveNow(req.RevokedAt)
	if err := s.checkClockLocked(now); err != nil {
		return RevocationRecord{}, err
	}

	rec, exists := s.state.Contacts[req.ContactID]
	if !exists {
		return RevocationRecord{}, fmt.Errorf("%w: %q", ErrPinNotFound, req.ContactID)
	}
	if req.Generation >= uint64(len(rec.Generations)) {
		return RevocationRecord{}, fmt.Errorf("%w: contact %q has no generation %d",
			ErrInvalidKeyring, req.ContactID, req.Generation)
	}
	target := rec.Generations[req.Generation]
	if req.Confirmation.ExpectedOldFP != "" &&
		subtle.ConstantTimeCompare([]byte(req.Confirmation.ExpectedOldFP), []byte(target.Public.Fingerprint)) != 1 {
		return RevocationRecord{}, fmt.Errorf("%w: expected_old_fp mismatch", ErrOperatorConfirmation)
	}

	confCopy := req.Confirmation
	confCopy.ConfirmedAt = req.Confirmation.ConfirmedAt.UTC()
	revRec := RevocationRecord{
		Schema:            RevocationRecordSchema,
		ContactID:         req.ContactID,
		Generation:        req.Generation,
		Fingerprint:       target.Public.Fingerprint,
		Reason:            strings.TrimSpace(req.Reason),
		RevokedAt:         now,
		CascadeSubsequent: req.CascadeSubsequent,
		Confirmation:      confCopy,
	}

	next := cloneState(s.state)
	nextRec := next.Contacts[req.ContactID]
	revTime := now
	for i := int(req.Generation); i < len(nextRec.Generations); i++ {
		if i > int(req.Generation) && !req.CascadeSubsequent {
			break
		}
		if nextRec.Generations[i].Status != StatusRevoked {
			nextRec.Generations[i].Status = StatusRevoked
			nextRec.Generations[i].RevokedAt = &revTime
			nextRec.Generations[i].RevokedBy = confCopy.OperatorID
			nextRec.Generations[i].RevocationReason = revRec.Reason
			if err := s.writeHistoryRevocation(RevocationRecord{
				Schema:            RevocationRecordSchema,
				ContactID:         req.ContactID,
				Generation:        nextRec.Generations[i].Generation,
				Fingerprint:       nextRec.Generations[i].Public.Fingerprint,
				Reason:            revRec.Reason,
				RevokedAt:         revTime,
				CascadeSubsequent: req.CascadeSubsequent,
				Confirmation:      confCopy,
			}); err != nil {
				return RevocationRecord{}, err
			}
		}
	}

	if activeIdx := effectiveActiveIndex(nextRec, now); activeIdx < 0 {
		nextRec.RequiresRePin = true
	}
	if err := s.commitStateLocked(next, now); err != nil {
		return RevocationRecord{}, err
	}
	return revRec, nil
}

// RevokeContact immediately revokes all non-revoked generations for contactID and sets RequiresRePin.
func (s *Store) RevokeContact(contactID, reason string, conf OperatorConfirmation) ([]RevocationRecord, error) {
	if err := validateSafeID(contactID); err != nil {
		return nil, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}
	if strings.TrimSpace(reason) == "" || strings.ContainsAny(reason, "\r\n\x00") {
		return nil, fmt.Errorf("%w: single-line revocation reason is required", ErrInvalidKeyring)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return nil, err
	}
	now := s.now()
	if err := s.checkClockLocked(now); err != nil {
		return nil, err
	}

	rec, exists := s.state.Contacts[contactID]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}
	latestGen := rec.Generations[len(rec.Generations)-1].Generation
	if err := validateOperatorConfirmation(conf, contactID, "", "", latestGen, false, false); err != nil {
		return nil, err
	}

	confCopy := conf
	confCopy.ConfirmedAt = conf.ConfirmedAt.UTC()
	next := cloneState(s.state)
	nextRec := next.Contacts[contactID]
	nextRec.RequiresRePin = true
	revTime := now
	var out []RevocationRecord

	for i := range nextRec.Generations {
		if nextRec.Generations[i].Status == StatusRevoked {
			continue
		}
		nextRec.Generations[i].Status = StatusRevoked
		nextRec.Generations[i].RevokedAt = &revTime
		nextRec.Generations[i].RevokedBy = confCopy.OperatorID
		nextRec.Generations[i].RevocationReason = strings.TrimSpace(reason)
		revRec := RevocationRecord{
			Schema:            RevocationRecordSchema,
			ContactID:         contactID,
			Generation:        nextRec.Generations[i].Generation,
			Fingerprint:       nextRec.Generations[i].Public.Fingerprint,
			Reason:            strings.TrimSpace(reason),
			RevokedAt:         revTime,
			CascadeSubsequent: true,
			Confirmation:      confCopy,
		}
		if err := s.writeHistoryRevocation(revRec); err != nil {
			return nil, err
		}
		out = append(out, revRec)
	}

	if err := s.commitStateLocked(next, now); err != nil {
		return nil, err
	}
	return out, nil
}

// RepinOutOfBand establishes a fresh monotonic generation after compromise/revocation
// using explicit operator confirmation and an out-of-band verification method.
// Previously revoked key material is permanently rejected.
func (s *Store) RepinOutOfBand(req RepinRequest) (GenerationRecord, error) {
	if err := validatePublicIdentityFull(req.NewPublic); err != nil {
		return GenerationRecord{}, err
	}
	if strings.TrimSpace(req.OutOfBandMethod) == "" || strings.ContainsAny(req.OutOfBandMethod, "\r\n\x00") {
		return GenerationRecord{}, fmt.Errorf("%w: out-of-band verification method is required", ErrOperatorConfirmation)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return GenerationRecord{}, err
	}
	now := s.resolveNow(req.RepinnedAt)
	if err := s.checkClockLocked(now); err != nil {
		return GenerationRecord{}, err
	}

	rec, exists := s.state.Contacts[req.NewPublic.ID]
	if !exists {
		return GenerationRecord{}, fmt.Errorf("%w: %q", ErrPinNotFound, req.NewPublic.ID)
	}
	nextGen := uint64(len(rec.Generations))
	if err := validateOperatorConfirmation(req.Confirmation, req.NewPublic.ID, "", req.NewPublic.Fingerprint, nextGen, false, true); err != nil {
		return GenerationRecord{}, err
	}

	for _, prev := range rec.Generations {
		if prev.Status == StatusRevoked && sameKeyMaterial(prev.Public, req.NewPublic) {
			return GenerationRecord{}, fmt.Errorf("%w: cannot re-pin key material from revoked generation %d",
				ErrKeyPreviouslyRevoked, prev.Generation)
		}
		if sameKeyMaterial(prev.Public, req.NewPublic) {
			return GenerationRecord{}, fmt.Errorf("%w: cannot re-pin key material from generation %d",
				ErrPinConflict, prev.Generation)
		}
	}

	if err := s.writeHistoryPublicKey(req.NewPublic.ID, nextGen, req.NewPublic); err != nil {
		return GenerationRecord{}, err
	}

	confCopy := req.Confirmation
	confCopy.ConfirmedAt = req.Confirmation.ConfirmedAt.UTC()
	newRec := GenerationRecord{
		Generation:           nextGen,
		Public:               req.NewPublic,
		Status:               StatusActive,
		Source:               "repinned_oob",
		OutOfBandMethod:      strings.TrimSpace(req.OutOfBandMethod),
		ActivatedAt:          now,
		OperatorConfirmation: &confCopy,
	}

	next := cloneState(s.state)
	nextRec := next.Contacts[req.NewPublic.ID]
	superseded := now
	for i := range nextRec.Generations {
		if nextRec.Generations[i].Status == StatusActive || nextRec.Generations[i].Status == StatusPending {
			nextRec.Generations[i].Status = StatusRetired
			if nextRec.Generations[i].SupersededAt == nil {
				nextRec.Generations[i].SupersededAt = &superseded
			}
			if nextRec.Generations[i].RetiresAt.IsZero() {
				nextRec.Generations[i].RetiresAt = now
			}
		}
	}
	nextRec.Generations = append(nextRec.Generations, newRec)
	nextRec.RequiresRePin = false
	nextRec.LastTrustRefreshAt = now

	if err := s.commitStateLocked(next, now); err != nil {
		return GenerationRecord{}, err
	}
	return cloneGeneration(newRec), nil
}

// RefreshTrust updates a non-revoked contact's trust refresh timestamp after an explicit check.
// Trust refresh never clears a revocation or RequiresRePin state.
func (s *Store) RefreshTrust(contactID string, refresh TrustRefresh) (FreshnessStatus, error) {
	if err := validateSafeID(contactID); err != nil {
		return FreshnessStatus{}, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}
	if strings.TrimSpace(refresh.Source) == "" || strings.ContainsAny(refresh.Source, "\r\n\x00") {
		return FreshnessStatus{}, fmt.Errorf("%w: trust refresh source is required", ErrInvalidKeyring)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return FreshnessStatus{}, err
	}
	now := s.resolveNow(refresh.RefreshedAt)
	if err := s.checkClockLocked(now); err != nil {
		return FreshnessStatus{}, err
	}

	rec, exists := s.state.Contacts[contactID]
	if !exists {
		return FreshnessStatus{}, fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}
	if rec.RequiresRePin {
		return FreshnessStatus{}, fmt.Errorf("%w: %w: contact %q requires out-of-band re-pinning",
			ErrKeyRevoked, ErrRePinRequired, contactID)
	}
	if activeIdx := effectiveActiveIndex(rec, now); activeIdx < 0 {
		return FreshnessStatus{}, fmt.Errorf("%w: contact %q has no active key", ErrNoActiveKey, contactID)
	}

	next := cloneState(s.state)
	next.Contacts[contactID].LastTrustRefreshAt = now
	if err := s.commitStateLocked(next, now); err != nil {
		return FreshnessStatus{}, err
	}

	return FreshnessStatus{
		ContactID:          contactID,
		LastTrustRefreshAt: now,
		CheckedAt:          now,
		TrustAge:           0,
		MaxTrustAge:        s.opts.DefaultMaxTrustAge,
		NeedsTrustRefresh:  false,
		StatusLabel:        "Trusted",
	}, nil
}

// CheckFreshness evaluates whether local trust state for contactID is sufficiently fresh.
func (s *Store) CheckFreshness(contactID string, opts CheckOptions) (FreshnessStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return FreshnessStatus{}, err
	}
	fs := evaluateFreshness(rec, now, maxAge)
	if rec.RequiresRePin {
		fs.StatusLabel = "Revoked - out-of-band re-pin required"
		return fs, fmt.Errorf("%w: %w", ErrKeyRevoked, ErrRePinRequired)
	}
	if fs.NeedsTrustRefresh {
		return fs, fmt.Errorf("%w: contact %q trust age %s exceeds %s",
			ErrNeedsTrustRefresh, contactID, fs.TrustAge, fs.MaxTrustAge)
	}
	return fs, nil
}

// InspectContact returns a non-mutating snapshot of a contact's generations, revocation
// status, and trust freshness without failing solely due to staleness or revocation.
func (s *Store) InspectContact(contactID string, opts CheckOptions) (ContactStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return ContactStatus{}, err
	}
	return buildContactStatus(rec, now, maxAge), nil
}

// ListContacts returns ContactStatus summaries for all contacts sorted by ContactID.
func (s *Store) ListContacts(opts CheckOptions) ([]ContactStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	st, _, _, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return nil, err
	}
	now := s.resolveNow(opts.Now)
	if err := checkClockState(st, now); err != nil {
		return nil, err
	}
	maxAge, err := s.resolveMaxTrustAge(opts.MaxTrustAge)
	if err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(st.Contacts))
	for id := range st.Contacts {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out := make([]ContactStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, buildContactStatus(st.Contacts[id], now, maxAge))
	}
	return out, nil
}

// History returns all retained public key generations for contactID in monotonic order.
func (s *Store) History(contactID string) ([]GenerationRecord, error) {
	if err := validateSafeID(contactID); err != nil {
		return nil, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	st, _, _, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return nil, err
	}
	rec, exists := st.Contacts[contactID]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}
	out := make([]GenerationRecord, len(rec.Generations))
	for i, g := range rec.Generations {
		out[i] = cloneGeneration(g)
	}
	return out, nil
}

// RotationStatements reads all retained signed RotationStatement artifacts for contactID.
func (s *Store) RotationStatements(contactID string) ([]RotationStatement, error) {
	if err := validateSafeID(contactID); err != nil {
		return nil, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	st, _, _, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return nil, err
	}
	if _, exists := st.Contacts[contactID]; !exists {
		return nil, fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}

	dir := filepath.Join(s.dir, historyDirName, contactID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("keyring: list history dir: %w", err)
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "rot-") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	stmts := make([]RotationStatement, 0, len(names))
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("keyring: read rotation statement %s: %w", name, err)
		}
		var stmt RotationStatement
		if err := decodeStrictJSON(data, &stmt); err != nil {
			return nil, fmt.Errorf("%w: decode %s: %v", ErrInvalidRotation, name, err)
		}
		stmts = append(stmts, stmt)
	}
	return stmts, nil
}
