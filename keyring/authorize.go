package keyring

import (
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"github.com/WillBeebe/posta"
)

// ActiveKey returns the single currently active key generation for contactID for outbound sends.
// Retired, pending, revoked, or stale contacts are rejected fail-closed.
func (s *Store) ActiveKey(contactID string, opts CheckOptions) (KeySelection, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return KeySelection{}, err
	}
	if rec.RequiresRePin {
		return KeySelection{StatusLabel: "Revoked - out-of-band re-pin required"},
			fmt.Errorf("%w: %w: contact %q requires out-of-band re-pinning", ErrKeyRevoked, ErrRePinRequired, contactID)
	}

	activeIdx := effectiveActiveIndex(rec, now)
	if activeIdx < 0 {
		return KeySelection{}, fmt.Errorf("%w: contact %q has no active key at %s", ErrNoActiveKey, contactID, now)
	}
	gen := rec.Generations[activeIdx]

	fs := evaluateFreshness(rec, now, maxAge)
	sel := KeySelection{
		ContactID:          contactID,
		Generation:         gen.Generation,
		Public:             gen.Public,
		Fingerprint:        gen.Public.Fingerprint,
		ActivatedAt:        gen.ActivatedAt,
		LastTrustRefreshAt: rec.LastTrustRefreshAt,
		NeedsTrustRefresh:  fs.NeedsTrustRefresh,
		StatusLabel:        fs.StatusLabel,
	}
	if fs.NeedsTrustRefresh {
		return sel, fmt.Errorf("%w: contact %q trust age %s exceeds %s",
			ErrNeedsTrustRefresh, contactID, fs.TrustAge, fs.MaxTrustAge)
	}
	return sel, nil
}

// AuthorizeRecipientKey verifies whether an incoming envelope addressed to (contactID, fingerprint)
// may be decrypted using either the active local recipient key or an old retired key within
// a bounded, explicitly configured GraceWindow. Revoked keys are always rejected immediately.
func (s *Store) AuthorizeRecipientKey(contactID, fingerprint string, opts RecipientCheckOptions) (RecipientKeyDecision, error) {
	if err := validateSHA256Digest(fingerprint); err != nil {
		return RecipientKeyDecision{}, fmt.Errorf("%w: fingerprint: %v", ErrInvalidIdentity, err)
	}
	if opts.GraceWindow < 0 || opts.GraceWindow > s.opts.MaxGraceWindow {
		return RecipientKeyDecision{}, fmt.Errorf("%w: grace window %s outside [0, %s]",
			ErrInvalidPolicy, opts.GraceWindow, s.opts.MaxGraceWindow)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return RecipientKeyDecision{}, err
	}

	idx := findGenerationByFingerprint(rec, fingerprint)
	if idx < 0 {
		return RecipientKeyDecision{}, fmt.Errorf("%w: unknown key fingerprint %s for %q",
			ErrPinNotFound, fingerprint, contactID)
	}
	gen := rec.Generations[idx]
	status := effectiveGenerationStatus(rec, idx, now)

	dec := RecipientKeyDecision{
		ContactID:  contactID,
		Generation: gen.Generation,
		Public:     gen.Public,
		Status:     status,
	}

	if status == StatusRevoked {
		dec.StatusLabel = "Revoked"
		dec.Reason = "recipient key generation is revoked"
		return dec, fmt.Errorf("%w: recipient key %q gen %d", ErrKeyRevoked, contactID, gen.Generation)
	}
	if rec.RequiresRePin {
		dec.StatusLabel = "Revoked - out-of-band re-pin required"
		dec.Reason = "recipient contact requires out-of-band re-pinning"
		return dec, fmt.Errorf("%w: %w: contact %q", ErrKeyRevoked, ErrRePinRequired, contactID)
	}

	fs := evaluateFreshness(rec, now, maxAge)
	dec.NeedsTrustRefresh = fs.NeedsTrustRefresh
	dec.StatusLabel = fs.StatusLabel
	if fs.NeedsTrustRefresh {
		dec.Reason = "trust metadata requires refresh"
		return dec, fmt.Errorf("%w: contact %q trust age %s exceeds %s",
			ErrNeedsTrustRefresh, contactID, fs.TrustAge, fs.MaxTrustAge)
	}

	switch status {
	case StatusActive:
		dec.Allowed = true
		return dec, nil
	case StatusPending:
		dec.Reason = "recipient key generation not yet active"
		return dec, fmt.Errorf("%w: %q gen %d activates at %s", ErrKeyNotYetActive, contactID, gen.Generation, gen.ActivatedAt)
	case StatusRetired:
		if opts.GraceWindow == 0 {
			dec.Reason = "old recipient key retired and no grace window configured"
			return dec, fmt.Errorf("%w: %w: %q gen %d", ErrGraceWindowDisabled, ErrKeyRetired, contactID, gen.Generation)
		}
		supersededAt := retiredAtForGeneration(rec, idx)
		graceEnd := supersededAt.Add(opts.GraceWindow)
		dec.GraceExpiresAt = graceEnd
		if !now.Before(graceEnd) {
			dec.Reason = fmt.Sprintf("recipient grace window expired at %s", graceEnd.Format(time.RFC3339Nano))
			return dec, fmt.Errorf("%w: %w: %q gen %d expired at %s", ErrGraceWindowExpired, ErrKeyRetired, contactID, gen.Generation, graceEnd)
		}
		dec.Allowed = true
		dec.InGraceWindow = true
		return dec, nil
	default:
		return dec, fmt.Errorf("%w: unexpected status %q", ErrInvalidKeyring, status)
	}
}

// RecordPreCutoffVerification durably records that an envelope with envelopeDigest from
// (contactID, fingerprint) passed local signature verification at local clock time verifiedAt.
// Callers must pass the trusted local verification time, never a sender-provided timestamp.
func (s *Store) RecordPreCutoffVerification(contactID, fingerprint, envelopeDigest string, verifiedAt time.Time) error {
	if err := validateSafeID(contactID); err != nil {
		return fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}
	if err := validateSHA256Digest(fingerprint); err != nil {
		return fmt.Errorf("%w: fingerprint: %v", ErrInvalidIdentity, err)
	}
	if err := validateSHA256Digest(envelopeDigest); err != nil {
		return fmt.Errorf("%w: envelope_digest: %v", ErrInvalidKeyring, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadAndVerifyLocked(); err != nil {
		return err
	}
	now := s.now()
	if err := s.checkClockLocked(now); err != nil {
		return err
	}
	if verifiedAt.IsZero() {
		verifiedAt = now
	} else {
		verifiedAt = verifiedAt.UTC()
	}
	if verifiedAt.After(now) {
		return fmt.Errorf("%w: verifiedAt %s is in the future relative to %s", ErrInvalidKeyring, verifiedAt, now)
	}
	if !s.state.HighWaterTime.IsZero() && verifiedAt.Before(s.state.HighWaterTime) {
		return fmt.Errorf("%w: verifiedAt %s precedes keyring high-water time %s",
			ErrClockRollback, verifiedAt, s.state.HighWaterTime)
	}

	rec, exists := s.state.Contacts[contactID]
	if !exists {
		return fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}
	idx := findGenerationByFingerprint(rec, fingerprint)
	if idx < 0 {
		return fmt.Errorf("%w: unknown key fingerprint %s for %q", ErrPinNotFound, fingerprint, contactID)
	}
	gen := rec.Generations[idx]
	status := effectiveGenerationStatus(rec, idx, verifiedAt)
	if gen.Status == StatusRevoked || rec.RequiresRePin {
		return fmt.Errorf("%w: %q gen %d", ErrKeyRevoked, contactID, gen.Generation)
	}
	if status == StatusPending {
		return fmt.Errorf("%w: %q gen %d not active at %s", ErrKeyNotYetActive, contactID, gen.Generation, verifiedAt)
	}
	if status == StatusRetired {
		cutoff := senderCutoffForGeneration(rec, idx)
		if !verifiedAt.Before(cutoff) {
			return fmt.Errorf("%w: %w: cannot record post-cutoff verification at %s (cutoff %s)",
				ErrReissueRequired, ErrKeyRetired, verifiedAt, cutoff)
		}
	}

	fs := evaluateFreshness(rec, now, s.opts.DefaultMaxTrustAge)
	if fs.NeedsTrustRefresh {
		return fmt.Errorf("%w: contact %q trust age %s exceeds %s",
			ErrNeedsTrustRefresh, contactID, fs.TrustAge, fs.MaxTrustAge)
	}

	vr := verifiedReceipt{
		Schema:            VerifiedReceiptSchema,
		ContactID:         contactID,
		Generation:        gen.Generation,
		Fingerprint:       fingerprint,
		EnvelopeDigest:    envelopeDigest,
		LocallyVerifiedAt: verifiedAt,
	}
	data, err := marshalPrettyJSON(vr)
	if err != nil {
		return fmt.Errorf("keyring: marshal verified receipt: %w", err)
	}
	return writeImmutableFile(s.verifiedReceiptPath(contactID, envelopeDigest), data, 0o600)
}

// AuthorizeSenderKey evaluates whether a sender key generation is authorized for receipt,
// opening, or continuation. Retired sender keys are accepted ONLY for mail locally verified
// before the rotation retirement cutoff; late arrivals are rejected with ErrReissueRequired.
func (s *Store) AuthorizeSenderKey(contactID, fingerprint string, opts SenderCheckOptions) (SenderKeyDecision, error) {
	if err := validateSHA256Digest(fingerprint); err != nil {
		return SenderKeyDecision{}, fmt.Errorf("%w: fingerprint: %v", ErrInvalidIdentity, err)
	}
	if opts.EnvelopeDigest != "" {
		if err := validateSHA256Digest(opts.EnvelopeDigest); err != nil {
			return SenderKeyDecision{}, fmt.Errorf("%w: envelope_digest: %v", ErrInvalidKeyring, err)
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return SenderKeyDecision{}, err
	}

	idx := findGenerationByFingerprint(rec, fingerprint)
	if idx < 0 {
		return SenderKeyDecision{}, fmt.Errorf("%w: unknown key fingerprint %s for %q",
			ErrPinNotFound, fingerprint, contactID)
	}
	gen := rec.Generations[idx]
	status := effectiveGenerationStatus(rec, idx, now)

	dec := SenderKeyDecision{
		ContactID:  contactID,
		Generation: gen.Generation,
		Public:     gen.Public,
		Status:     status,
	}

	if status == StatusRevoked {
		dec.StatusLabel = "Revoked"
		dec.Reason = "sender key generation is revoked"
		return dec, fmt.Errorf("%w: sender %q gen %d", ErrKeyRevoked, contactID, gen.Generation)
	}
	if rec.RequiresRePin {
		dec.StatusLabel = "Revoked - out-of-band re-pin required"
		dec.Reason = "sender contact requires out-of-band re-pinning"
		return dec, fmt.Errorf("%w: %w: contact %q", ErrKeyRevoked, ErrRePinRequired, contactID)
	}

	fs := evaluateFreshness(rec, now, maxAge)
	dec.NeedsTrustRefresh = fs.NeedsTrustRefresh
	dec.StatusLabel = fs.StatusLabel
	if fs.NeedsTrustRefresh {
		dec.Reason = "trust metadata requires refresh"
		return dec, fmt.Errorf("%w: contact %q trust age %s exceeds %s",
			ErrNeedsTrustRefresh, contactID, fs.TrustAge, fs.MaxTrustAge)
	}

	var localVerifiedAt time.Time
	if opts.EnvelopeDigest != "" {
		vr, err := s.readVerifiedReceipt(contactID, opts.EnvelopeDigest)
		if err != nil {
			return dec, err
		}
		if vr != nil {
			if subtle.ConstantTimeCompare([]byte(vr.Fingerprint), []byte(fingerprint)) != 1 || vr.Generation != gen.Generation {
				return dec, fmt.Errorf("%w: verified receipt bound to different key generation", ErrPinConflict)
			}
			localVerifiedAt = vr.LocallyVerifiedAt.UTC()
		}
	}
	if !opts.LocallyVerifiedAt.IsZero() {
		lv := opts.LocallyVerifiedAt.UTC()
		if lv.After(now) {
			return dec, fmt.Errorf("%w: locally_verified_at %s is in the future", ErrInvalidKeyring, lv)
		}
		if localVerifiedAt.IsZero() || lv.Before(localVerifiedAt) {
			localVerifiedAt = lv
		}
	}

	switch status {
	case StatusActive:
		dec.Allowed = true
		if !localVerifiedAt.IsZero() {
			dec.VerifiedAt = localVerifiedAt
		}
		return dec, nil
	case StatusPending:
		dec.Reason = "sender key generation not yet active"
		return dec, fmt.Errorf("%w: %q gen %d activates at %s", ErrKeyNotYetActive, contactID, gen.Generation, gen.ActivatedAt)
	case StatusRetired:
		cutoff := senderCutoffForGeneration(rec, idx)
		dec.CutoffAt = cutoff
		if !localVerifiedAt.IsZero() {
			dec.VerifiedAt = localVerifiedAt
			if localVerifiedAt.Before(cutoff) && !localVerifiedAt.Before(gen.ActivatedAt) {
				dec.Allowed = true
				dec.PreCutoffVerified = true
				return dec, nil
			}
			dec.RequiresReissue = true
			dec.Reason = "retired sender key was not locally verified before cutoff"
			return dec, fmt.Errorf("%w: %w: %q gen %d verified at %s after cutoff %s",
				ErrReissueRequired, ErrKeyRetired, contactID, gen.Generation, localVerifiedAt, cutoff)
		}
		if now.Before(cutoff) {
			dec.Allowed = true
			return dec, nil
		}
		dec.RequiresReissue = true
		dec.Reason = "retired sender key late arrival requires reissue"
		return dec, fmt.Errorf("%w: %w: %q gen %d retired at cutoff %s",
			ErrReissueRequired, ErrKeyRetired, contactID, gen.Generation, cutoff)
	default:
		return dec, fmt.Errorf("%w: unexpected status %q", ErrInvalidKeyring, status)
	}
}

// CheckPendingDecision validates whether a pending operator/workflow decision bound
// to (contactID, generation, fingerprint) remains valid or has been invalidated by
// compromise/revocation, re-pin quarantine, or stale trust.
func (s *Store) CheckPendingDecision(contactID string, generation uint64, fingerprint string, opts CheckOptions) (PendingDecisionStatus, error) {
	if err := validateSHA256Digest(fingerprint); err != nil {
		return PendingDecisionStatus{}, fmt.Errorf("%w: fingerprint: %v", ErrInvalidIdentity, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, now, maxAge, err := s.prepareReadCheckLocked(contactID, opts.Now, opts.MaxTrustAge)
	if err != nil {
		return PendingDecisionStatus{}, err
	}
	if generation >= uint64(len(rec.Generations)) {
		return PendingDecisionStatus{}, fmt.Errorf("%w: contact %q has no generation %d",
			ErrPinNotFound, contactID, generation)
	}
	gen := rec.Generations[generation]
	if subtle.ConstantTimeCompare([]byte(gen.Public.Fingerprint), []byte(fingerprint)) != 1 {
		return PendingDecisionStatus{}, fmt.Errorf("%w: generation %d fingerprint mismatch",
			ErrPinConflict, generation)
	}

	status := effectiveGenerationStatus(rec, int(generation), now)
	out := PendingDecisionStatus{
		ContactID:     contactID,
		Generation:    generation,
		Fingerprint:   fingerprint,
		Status:        status,
		RequiresRePin: rec.RequiresRePin,
	}

	if status == StatusRevoked || rec.RequiresRePin {
		out.StatusLabel = "Invalidated - key compromised or revoked"
		out.Reason = "key generation or contact revoked; pending decision invalidated"
		return out, fmt.Errorf("%w: %w: contact %q gen %d", ErrDecisionInvalidated, ErrKeyRevoked, contactID, generation)
	}

	fs := evaluateFreshness(rec, now, maxAge)
	out.NeedsTrustRefresh = fs.NeedsTrustRefresh
	out.StatusLabel = fs.StatusLabel
	if fs.NeedsTrustRefresh {
		out.Reason = "trust metadata requires refresh before continuing pending decision"
		return out, fmt.Errorf("%w: %w: contact %q", ErrNeedsTrustRefresh, ErrDecisionInvalidated, contactID)
	}

	out.Valid = true
	return out, nil
}

// CheckSenderEnvelope checks sender key authorization for env against the managed keyring
// without ever trusting the sender-provided env.CreatedAt timestamp for cutoff enforcement.
func (s *Store) CheckSenderEnvelope(env *posta.Envelope, opts SenderCheckOptions) (SenderKeyDecision, error) {
	if env == nil {
		return SenderKeyDecision{}, fmt.Errorf("%w: nil envelope", posta.ErrInvalidEnvelope)
	}
	digest, err := env.Digest()
	if err != nil {
		return SenderKeyDecision{}, err
	}
	opts.EnvelopeDigest = digest
	return s.AuthorizeSenderKey(env.SenderID, env.SenderFingerprint, opts)
}

// OpenWithKeyring authorizes both the recipient key (including bounded explicit grace for
// old local recipient keys) and the sender key (rejecting revoked keys, late retired-key
// arrivals without trusting sender timestamps, and stale trust), then opens env via posta.Open.
func (s *Store) OpenWithKeyring(env *posta.Envelope, recipients []*posta.PrivateIdentity, opts OpenEnvelopeOptions) (*OpenedEnvelopeResult, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", posta.ErrInvalidEnvelope)
	}
	digest, err := env.Digest()
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = s.now()
	} else {
		now = now.UTC()
	}

	rcptDec, err := s.AuthorizeRecipientKey(env.RecipientID, env.RecipientFingerprint, RecipientCheckOptions{
		Now:         now,
		GraceWindow: opts.RecipientGraceWindow,
		MaxTrustAge: opts.MaxTrustAge,
		Operation:   OpOpen,
	})
	if err != nil {
		return nil, err
	}

	var recipientPriv *posta.PrivateIdentity
	for _, cand := range recipients {
		if cand == nil {
			continue
		}
		if cand.ID == env.RecipientID &&
			subtle.ConstantTimeCompare([]byte(cand.Public.Fingerprint), []byte(env.RecipientFingerprint)) == 1 {
			recipientPriv = cand
			break
		}
	}
	if recipientPriv == nil {
		return nil, fmt.Errorf("%w: no matching local private identity provided for %q (%s)",
			posta.ErrWrongRecipient, env.RecipientID, env.RecipientFingerprint)
	}

	senderDec, err := s.AuthorizeSenderKey(env.SenderID, env.SenderFingerprint, SenderCheckOptions{
		Now:               now,
		EnvelopeDigest:    digest,
		LocallyVerifiedAt: opts.LocallyVerifiedAt,
		MaxTrustAge:       opts.MaxTrustAge,
		Operation:         OpOpen,
	})
	if err != nil {
		return nil, err
	}

	openOpts := opts.OpenOptions
	if openOpts.Now.IsZero() {
		openOpts.Now = now
	}
	opened, err := posta.Open(env, recipientPriv, senderDec.Public, openOpts)
	if err != nil {
		return nil, err
	}

	return &OpenedEnvelopeResult{
		Opened:    opened,
		Sender:    senderDec,
		Recipient: rcptDec,
	}, nil
}

func (s *Store) prepareReadCheckLocked(contactID string, nowOverride time.Time, maxTrustAgeOverride time.Duration) (*contactRecord, time.Time, time.Duration, error) {
	if err := validateSafeID(contactID); err != nil {
		return nil, time.Time{}, 0, fmt.Errorf("%w: contact_id: %v", ErrInvalidIdentity, err)
	}
	st, _, _, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	now := s.resolveNow(nowOverride)
	if err := checkClockState(st, now); err != nil {
		return nil, time.Time{}, 0, err
	}
	maxAge, err := s.resolveMaxTrustAge(maxTrustAgeOverride)
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	rec, exists := st.Contacts[contactID]
	if !exists {
		return nil, time.Time{}, 0, fmt.Errorf("%w: %q", ErrPinNotFound, contactID)
	}
	return rec, now, maxAge, nil
}

func (s *Store) checkClockLocked(now time.Time) error {
	return checkClockState(s.state, now)
}

func checkClockState(st *keyringState, now time.Time) error {
	if st != nil && !st.HighWaterTime.IsZero() && now.Before(st.HighWaterTime) {
		return fmt.Errorf("%w: current time %s precedes recorded high-water time %s",
			ErrClockRollback, now.UTC(), st.HighWaterTime)
	}
	return nil
}

func (s *Store) resolveMaxTrustAge(override time.Duration) (time.Duration, error) {
	if override < 0 {
		return 0, fmt.Errorf("%w: negative max_trust_age %s", ErrInvalidPolicy, override)
	}
	if override > 0 {
		return override, nil
	}
	return s.opts.DefaultMaxTrustAge, nil
}

func validateOperatorConfirmation(conf OperatorConfirmation, contactID, oldFP, newFP string, gen uint64, requireOldFP, requireNewFP bool) error {
	if !conf.Confirmed {
		return fmt.Errorf("%w: confirmation flag is false", ErrOperatorConfirmation)
	}
	if strings.TrimSpace(conf.OperatorID) == "" || strings.ContainsAny(conf.OperatorID, "\r\n\x00") {
		return fmt.Errorf("%w: operator_id is required", ErrOperatorConfirmation)
	}
	if conf.ConfirmedAt.IsZero() {
		return fmt.Errorf("%w: confirmed_at is required", ErrOperatorConfirmation)
	}
	if conf.ExpectedContactID != contactID {
		return fmt.Errorf("%w: expected_contact_id %q does not match %q",
			ErrOperatorConfirmation, conf.ExpectedContactID, contactID)
	}
	if conf.ExpectedGeneration != gen {
		return fmt.Errorf("%w: expected_generation %d does not match %d",
			ErrOperatorConfirmation, conf.ExpectedGeneration, gen)
	}
	if requireOldFP && subtle.ConstantTimeCompare([]byte(conf.ExpectedOldFP), []byte(oldFP)) != 1 {
		return fmt.Errorf("%w: expected_old_fp mismatch", ErrOperatorConfirmation)
	}
	if requireNewFP && subtle.ConstantTimeCompare([]byte(conf.ExpectedNewFP), []byte(newFP)) != 1 {
		return fmt.Errorf("%w: expected_new_fp mismatch", ErrOperatorConfirmation)
	}
	return nil
}

func evaluateFreshness(rec *contactRecord, now time.Time, maxAge time.Duration) FreshnessStatus {
	var age time.Duration
	stale := rec.LastTrustRefreshAt.IsZero()
	if !stale {
		age = now.Sub(rec.LastTrustRefreshAt)
		if age < 0 || age > maxAge {
			stale = true
		}
	}
	label := "Trusted"
	if stale {
		label = "Needs trust refresh"
	}
	return FreshnessStatus{
		ContactID:          rec.ContactID,
		LastTrustRefreshAt: rec.LastTrustRefreshAt,
		CheckedAt:          now,
		TrustAge:           age,
		MaxTrustAge:        maxAge,
		NeedsTrustRefresh:  stale,
		StatusLabel:        label,
	}
}

func buildContactStatus(rec *contactRecord, now time.Time, maxAge time.Duration) ContactStatus {
	fs := evaluateFreshness(rec, now, maxAge)
	gens := make([]GenerationRecord, len(rec.Generations))
	var hasActive bool
	var activeGen uint64
	var activeFP string
	for i, g := range rec.Generations {
		gCopy := cloneGeneration(g)
		gCopy.Status = effectiveGenerationStatus(rec, i, now)
		if gCopy.Status == StatusActive {
			hasActive = true
			activeGen = gCopy.Generation
			activeFP = gCopy.Public.Fingerprint
		}
		gens[i] = gCopy
	}
	label := fs.StatusLabel
	if rec.RequiresRePin || !hasActive {
		if rec.RequiresRePin {
			label = "Revoked - out-of-band re-pin required"
		} else if !fs.NeedsTrustRefresh {
			label = "No active key"
		}
	}
	return ContactStatus{
		ContactID:          rec.ContactID,
		HasActive:          hasActive,
		ActiveGeneration:   activeGen,
		ActiveFingerprint:  activeFP,
		RequiresRePin:      rec.RequiresRePin,
		NeedsTrustRefresh:  fs.NeedsTrustRefresh,
		StatusLabel:        label,
		LastTrustRefreshAt: rec.LastTrustRefreshAt,
		TrustAge:           fs.TrustAge,
		MaxTrustAge:        maxAge,
		Generations:        gens,
	}
}

func effectiveGenerationStatus(rec *contactRecord, idx int, now time.Time) GenerationStatus {
	g := rec.Generations[idx]
	if g.Status == StatusRevoked {
		return StatusRevoked
	}
	if now.Before(g.ActivatedAt) {
		return StatusPending
	}
	for j := idx + 1; j < len(rec.Generations); j++ {
		next := rec.Generations[j]
		if !now.Before(next.ActivatedAt) {
			if next.Status != StatusRevoked || (next.RevokedAt != nil && !next.RevokedAt.Before(next.ActivatedAt)) {
				return StatusRetired
			}
			if next.Source == "repinned_oob" {
				return StatusRetired
			}
		}
	}
	return StatusActive
}

func effectiveActiveIndex(rec *contactRecord, now time.Time) int {
	for i := len(rec.Generations) - 1; i >= 0; i-- {
		if effectiveGenerationStatus(rec, i, now) == StatusActive {
			return i
		}
	}
	return -1
}

func findGenerationByFingerprint(rec *contactRecord, fp string) int {
	for i := len(rec.Generations) - 1; i >= 0; i-- {
		if subtle.ConstantTimeCompare([]byte(rec.Generations[i].Public.Fingerprint), []byte(fp)) == 1 {
			return i
		}
	}
	return -1
}

func retiredAtForGeneration(rec *contactRecord, idx int) time.Time {
	g := rec.Generations[idx]
	if g.SupersededAt != nil {
		return g.SupersededAt.UTC()
	}
	if idx+1 < len(rec.Generations) {
		return rec.Generations[idx+1].ActivatedAt.UTC()
	}
	return g.RetiresAt.UTC()
}

func senderCutoffForGeneration(rec *contactRecord, idx int) time.Time {
	g := rec.Generations[idx]
	if !g.RetiresAt.IsZero() {
		return g.RetiresAt.UTC()
	}
	return retiredAtForGeneration(rec, idx)
}

func cloneGeneration(g GenerationRecord) GenerationRecord {
	out := g
	if g.SupersededAt != nil {
		t := *g.SupersededAt
		out.SupersededAt = &t
	}
	if g.RevokedAt != nil {
		t := *g.RevokedAt
		out.RevokedAt = &t
	}
	if g.OperatorConfirmation != nil {
		oc := *g.OperatorConfirmation
		out.OperatorConfirmation = &oc
	}
	return out
}
