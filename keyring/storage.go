package keyring

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/posta"
)

const (
	keyringStateFile = "keyring.json"
	historyDirName   = "history"
	verifiedDirName  = "verified"
)

// Store manages versioned contact key histories, routine rotations, revocations,
// trust freshness, and an external rollback-detection checkpoint.
type Store struct {
	mu             sync.RWMutex
	dir            string
	checkpointPath string
	opts           Options
	clock          func() time.Time
	state          *keyringState
	checkpoint     *Checkpoint
}

// Open opens or initializes a managed keyring in dir backed by an external
// rollback-detection checkpoint at checkpointPath.
//
// checkpointPath MUST reside outside dir so restoring dir from backup cannot
// silently revert the checkpoint. Open refuses to open a directory containing
// legacy *.pub.json pins without managed keyring metadata.
func Open(dir, checkpointPath string, opts Options) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty keyring directory", ErrInvalidKeyring)
	}
	if strings.TrimSpace(checkpointPath) == "" {
		return nil, fmt.Errorf("%w: external checkpoint path is required", ErrInvalidPolicy)
	}
	if opts.DefaultMaxTrustAge < 0 || opts.MaxGraceWindow < 0 || opts.MaxRotationOverlap < 0 {
		return nil, fmt.Errorf("%w: negative policy duration", ErrInvalidPolicy)
	}
	if opts.DefaultMaxTrustAge == 0 {
		opts.DefaultMaxTrustAge = DefaultMaxTrustAge
	}
	if opts.MaxGraceWindow == 0 {
		opts.MaxGraceWindow = DefaultMaxGraceWindow
	}
	if opts.MaxRotationOverlap == 0 {
		opts.MaxRotationOverlap = DefaultMaxRotationOverlap
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	absDir, err := resolveComparablePath(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve keyring dir: %v", ErrInvalidKeyring, err)
	}
	absCP, err := resolveComparablePath(checkpointPath)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve checkpoint path: %v", ErrInvalidPolicy, err)
	}
	if isSameOrSubpath(absDir, absCP) {
		return nil, fmt.Errorf("%w: checkpoint path %q must reside outside keyring directory %q",
			ErrInvalidPolicy, checkpointPath, dir)
	}

	if info, err := os.Stat(absDir); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: %q is not a directory", ErrInvalidKeyring, dir)
		}
		if hasLegacy, err := dirHasLegacyPinsOnly(absDir); err != nil {
			return nil, err
		} else if hasLegacy {
			return nil, fmt.Errorf("%w: %q contains legacy *.pub.json pins; migrate into a separate managed keyring directory",
				ErrLegacyPinStoreDir, dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("keyring: stat dir: %w", err)
	}

	if info, err := os.Stat(absCP); err == nil && info.IsDir() {
		return nil, fmt.Errorf("%w: checkpoint path %q is a directory", ErrInvalidPolicy, checkpointPath)
	}

	if err := os.MkdirAll(filepath.Join(absDir, historyDirName), 0o700); err != nil {
		return nil, fmt.Errorf("keyring: create history dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(absDir, verifiedDirName), 0o700); err != nil {
		return nil, fmt.Errorf("keyring: create verified dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absCP), 0o700); err != nil {
		return nil, fmt.Errorf("keyring: create checkpoint parent dir: %w", err)
	}

	s := &Store{
		dir:            absDir,
		checkpointPath: absCP,
		opts:           opts,
		clock:          clock,
	}

	if err := s.initOrLoadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the cleaned absolute path to the managed keyring directory.
func (s *Store) Dir() string {
	return s.dir
}

// CheckpointPath returns the cleaned absolute path to the external rollback checkpoint.
func (s *Store) CheckpointPath() string {
	return s.checkpointPath
}

// Checkpoint returns a copy of the verified external rollback-detection checkpoint.
func (s *Store) Checkpoint() (Checkpoint, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, cp, _, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return Checkpoint{}, err
	}
	return cloneCheckpoint(cp), nil
}

func (s *Store) statePath() string {
	return filepath.Join(s.dir, keyringStateFile)
}

func (s *Store) now() time.Time {
	return s.clock().UTC()
}

func (s *Store) resolveNow(override time.Time) time.Time {
	if !override.IsZero() {
		return override.UTC()
	}
	return s.now()
}

func (s *Store) initOrLoadLocked() error {
	stateExists, err := fileExists(s.statePath())
	if err != nil {
		return fmt.Errorf("keyring: check state file: %w", err)
	}
	cpExists, err := fileExists(s.checkpointPath)
	if err != nil {
		return fmt.Errorf("keyring: check checkpoint file: %w", err)
	}

	if !stateExists && !cpExists {
		st := &keyringState{
			Schema:   KeyringSchema,
			StateSeq: 0,
			Contacts: make(map[string]*contactRecord),
		}
		st.StateDigest = computeStateDigest(st)
		cp := checkpointFromState(st)
		if err := s.writeStateAndCheckpoint(st, cp); err != nil {
			return err
		}
		s.state = st
		s.checkpoint = cp
		return nil
	}

	recoveredCP, err := s.loadAndVerifyLocked()
	if err != nil {
		return err
	}
	if recoveredCP {
		cp := checkpointFromState(s.state)
		if err := writeCheckpointFile(s.checkpointPath, cp); err != nil {
			return err
		}
		s.checkpoint = cp
	}
	return nil
}

// loadAndVerifyLocked reads and verifies disk state under exclusive write lock,
// updating s.state and s.checkpoint.
func (s *Store) loadAndVerifyLocked() (bool, error) {
	st, cp, needsAdvance, err := s.loadAndVerifyFromDisk()
	if err != nil {
		return false, err
	}
	s.state = st
	s.checkpoint = cp
	return needsAdvance, nil
}

// loadAndVerifyFromDisk reads keyring.json and checkpointPath from disk without mutating s,
// verifying internal integrity and monotonic invariants against the external checkpoint.
// Returns true if keyring.json cleanly advanced by 1 ahead of checkpoint (crash recovery).
func (s *Store) loadAndVerifyFromDisk() (*keyringState, *Checkpoint, bool, error) {
	st, stErr := loadKeyringState(s.statePath())
	cp, cpErr := loadCheckpointFile(s.checkpointPath)

	if cpErr != nil {
		if errors.Is(cpErr, os.ErrNotExist) {
			if stErr != nil {
				return nil, nil, false, fmt.Errorf("%w: missing checkpoint and invalid state: %v", ErrRollbackDetected, stErr)
			}
			if st.StateSeq > 0 || len(st.Contacts) > 0 || st.LegacyMigrationDone {
				return nil, nil, false, fmt.Errorf("%w: external checkpoint missing for non-empty keyring (seq=%d)",
					ErrRollbackDetected, st.StateSeq)
			}
			return st, checkpointFromState(st), true, nil
		}
		return nil, nil, false, fmt.Errorf("%w: read external checkpoint: %v", ErrRollbackDetected, cpErr)
	}

	if stErr != nil {
		if errors.Is(stErr, os.ErrNotExist) {
			return nil, nil, false, fmt.Errorf("%w: keyring state missing while checkpoint exists (seq=%d)",
				ErrRollbackDetected, cp.StateSeq)
		}
		return nil, nil, false, fmt.Errorf("%w: read keyring state: %v", ErrInvalidKeyring, stErr)
	}

	if err := validateStateIntegrity(st); err != nil {
		return nil, nil, false, err
	}

	needsCheckpointAdvance, err := verifyAgainstCheckpoint(st, cp)
	if err != nil {
		return nil, nil, false, err
	}

	return st, cp, needsCheckpointAdvance, nil
}

func validateStateIntegrity(st *keyringState) error {
	if st == nil || st.Schema != KeyringSchema {
		return fmt.Errorf("%w: invalid keyring schema", ErrInvalidKeyring)
	}
	wantDigest := computeStateDigest(st)
	if subtle.ConstantTimeCompare([]byte(st.StateDigest), []byte(wantDigest)) != 1 {
		return fmt.Errorf("%w: keyring state digest mismatch (tampered state)", ErrRollbackDetected)
	}
	if st.Contacts == nil {
		st.Contacts = make(map[string]*contactRecord)
	}
	for id, rec := range st.Contacts {
		if err := validateSafeID(id); err != nil {
			return fmt.Errorf("%w: contact key %q: %v", ErrInvalidKeyring, id, err)
		}
		if rec == nil || rec.Schema != ContactSchema || rec.ContactID != id {
			return fmt.Errorf("%w: malformed contact record %q", ErrInvalidKeyring, id)
		}
		if len(rec.Generations) == 0 {
			return fmt.Errorf("%w: contact %q has zero generations", ErrInvalidKeyring, id)
		}
		for i, g := range rec.Generations {
			if g.Generation != uint64(i) {
				return fmt.Errorf("%w: contact %q non-sequential generation %d at index %d",
					ErrNonMonotonicGeneration, id, g.Generation, i)
			}
			if g.Public.ID != id {
				return fmt.Errorf("%w: contact %q generation %d id mismatch %q",
					ErrInvalidKeyring, id, g.Generation, g.Public.ID)
			}
			if err := validatePublicIdentityFull(g.Public); err != nil {
				return fmt.Errorf("%w: contact %q gen %d: %v", ErrInvalidKeyring, id, g.Generation, err)
			}
		}
	}
	return nil
}

func verifyAgainstCheckpoint(st *keyringState, cp *Checkpoint) (bool, error) {
	if cp.Schema != CheckpointSchema {
		return false, fmt.Errorf("%w: invalid checkpoint schema %q", ErrRollbackDetected, cp.Schema)
	}
	if err := validateSHA256Digest(cp.StateDigest); err != nil && !(cp.StateSeq == 0 && cp.StateDigest == "") {
		return false, fmt.Errorf("%w: invalid checkpoint digest: %v", ErrRollbackDetected, err)
	}
	if st.StateSeq < cp.StateSeq {
		return false, fmt.Errorf("%w: keyring state_seq %d behind checkpoint %d",
			ErrRollbackDetected, st.StateSeq, cp.StateSeq)
	}
	if !cp.HighWaterTime.IsZero() && st.HighWaterTime.Before(cp.HighWaterTime) {
		return false, fmt.Errorf("%w: keyring high-water time %s precedes checkpoint %s",
			ErrRollbackDetected, st.HighWaterTime, cp.HighWaterTime)
	}
	if cp.LegacyMigrationDone && !st.LegacyMigrationDone {
		return false, fmt.Errorf("%w: legacy migration flag rolled back", ErrRollbackDetected)
	}

	for id, ccp := range cp.Contacts {
		rec, ok := st.Contacts[id]
		if !ok {
			return false, fmt.Errorf("%w: contact %q missing relative to checkpoint", ErrRollbackDetected, id)
		}
		latest := rec.Generations[len(rec.Generations)-1]
		if latest.Generation < ccp.HighestGeneration {
			return false, fmt.Errorf("%w: contact %q highest generation %d behind checkpoint %d",
				ErrRollbackDetected, id, latest.Generation, ccp.HighestGeneration)
		}
		if latest.Generation == ccp.HighestGeneration &&
			subtle.ConstantTimeCompare([]byte(latest.Public.Fingerprint), []byte(ccp.LatestFingerprint)) != 1 {
			return false, fmt.Errorf("%w: contact %q generation %d fingerprint mismatch vs checkpoint",
				ErrRollbackDetected, id, latest.Generation)
		}
		for _, revGen := range ccp.RevokedGenerations {
			if revGen >= uint64(len(rec.Generations)) || rec.Generations[revGen].Status != StatusRevoked {
				return false, fmt.Errorf("%w: contact %q generation %d revocation missing relative to checkpoint",
					ErrRollbackDetected, id, revGen)
			}
		}
		if ccp.RequiresRePin && latest.Generation == ccp.HighestGeneration && !rec.RequiresRePin {
			return false, fmt.Errorf("%w: contact %q requires_repin cleared without new generation",
				ErrRollbackDetected, id)
		}
		if !ccp.LastTrustRefreshAt.IsZero() && rec.LastTrustRefreshAt.Before(ccp.LastTrustRefreshAt) {
			return false, fmt.Errorf("%w: contact %q trust refresh timestamp rolled back",
				ErrRollbackDetected, id)
		}
	}

	if st.StateSeq == cp.StateSeq {
		if subtle.ConstantTimeCompare([]byte(st.StateDigest), []byte(cp.StateDigest)) != 1 {
			return false, fmt.Errorf("%w: keyring digest %s != checkpoint digest %s at seq %d",
				ErrRollbackDetected, st.StateDigest, cp.StateDigest, st.StateSeq)
		}
		return false, nil
	}

	// st.StateSeq > cp.StateSeq: only allow clean single-step crash recovery ahead of checkpoint.
	if st.StateSeq == cp.StateSeq+1 &&
		subtle.ConstantTimeCompare([]byte(st.PrevStateDigest), []byte(cp.StateDigest)) == 1 {
		return true, nil
	}
	return false, fmt.Errorf("%w: keyring seq %d incompatible with checkpoint seq %d",
		ErrRollbackDetected, st.StateSeq, cp.StateSeq)
}

func checkpointFromState(st *keyringState) *Checkpoint {
	contacts := make(map[string]ContactCheckpoint, len(st.Contacts))
	for id, rec := range st.Contacts {
		latest := rec.Generations[len(rec.Generations)-1]
		var revoked []uint64
		var activeGen uint64
		var hasActive bool
		var activeFP string
		for _, g := range rec.Generations {
			if g.Status == StatusRevoked {
				revoked = append(revoked, g.Generation)
			}
			if g.Status == StatusActive {
				activeGen = g.Generation
				hasActive = true
				activeFP = g.Public.Fingerprint
			}
		}
		sort.Slice(revoked, func(i, j int) bool { return revoked[i] < revoked[j] })
		contacts[id] = ContactCheckpoint{
			HighestGeneration:  latest.Generation,
			ActiveGeneration:   activeGen,
			HasActive:          hasActive,
			ActiveFingerprint:  activeFP,
			LatestFingerprint:  latest.Public.Fingerprint,
			RequiresRePin:      rec.RequiresRePin,
			RevokedGenerations: revoked,
			LastTrustRefreshAt: rec.LastTrustRefreshAt,
		}
	}
	return &Checkpoint{
		Schema:              CheckpointSchema,
		StateSeq:            st.StateSeq,
		StateDigest:         st.StateDigest,
		PrevStateDigest:     st.PrevStateDigest,
		LegacyMigrationDone: st.LegacyMigrationDone,
		HighWaterTime:       st.HighWaterTime,
		UpdatedAt:           st.UpdatedAt,
		Contacts:            contacts,
	}
}

func (s *Store) commitStateLocked(next *keyringState, now time.Time) error {
	next.Schema = KeyringSchema
	next.PrevStateDigest = s.state.StateDigest
	next.StateSeq = s.state.StateSeq + 1
	next.UpdatedAt = now.UTC()
	if s.state.HighWaterTime.IsZero() || now.After(s.state.HighWaterTime) {
		next.HighWaterTime = now.UTC()
	} else {
		next.HighWaterTime = s.state.HighWaterTime
	}
	next.StateDigest = computeStateDigest(next)
	cp := checkpointFromState(next)

	if err := s.writeStateAndCheckpoint(next, cp); err != nil {
		return err
	}
	s.state = next
	s.checkpoint = cp
	return nil
}

func (s *Store) writeStateAndCheckpoint(st *keyringState, cp *Checkpoint) error {
	stBytes, err := marshalPrettyJSON(st)
	if err != nil {
		return fmt.Errorf("keyring: marshal state: %w", err)
	}
	if err := writeFileAtomic(s.statePath(), stBytes, 0o600, true); err != nil {
		return fmt.Errorf("keyring: write state: %w", err)
	}
	if err := writeCheckpointFile(s.checkpointPath, cp); err != nil {
		return err
	}
	return nil
}

func writeCheckpointFile(path string, cp *Checkpoint) error {
	cpBytes, err := marshalPrettyJSON(cp)
	if err != nil {
		return fmt.Errorf("keyring: marshal checkpoint: %w", err)
	}
	if err := writeFileAtomic(path, cpBytes, 0o600, true); err != nil {
		return fmt.Errorf("keyring: write checkpoint: %w", err)
	}
	return nil
}

func (s *Store) writeHistoryPublicKey(contactID string, gen uint64, pub posta.PublicIdentity) error {
	dir := filepath.Join(s.dir, historyDirName, contactID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keyring: create history dir: %w", err)
	}
	data, err := marshalPrettyJSON(pub)
	if err != nil {
		return fmt.Errorf("keyring: marshal history public key: %w", err)
	}
	target := filepath.Join(dir, fmt.Sprintf("gen-%06d.pub.json", gen))
	return writeImmutableFile(target, data, 0o644)
}

func (s *Store) writeHistoryRotation(contactID string, gen uint64, stmt *RotationStatement) error {
	dir := filepath.Join(s.dir, historyDirName, contactID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keyring: create history dir: %w", err)
	}
	data, err := marshalPrettyJSON(stmt)
	if err != nil {
		return fmt.Errorf("keyring: marshal history rotation: %w", err)
	}
	target := filepath.Join(dir, fmt.Sprintf("rot-%06d.json", gen))
	return writeImmutableFile(target, data, 0o644)
}

func (s *Store) writeHistoryRevocation(rec RevocationRecord) error {
	dir := filepath.Join(s.dir, historyDirName, rec.ContactID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keyring: create history dir: %w", err)
	}
	data, err := marshalPrettyJSON(rec)
	if err != nil {
		return fmt.Errorf("keyring: marshal history revocation: %w", err)
	}
	target := filepath.Join(dir, fmt.Sprintf("rev-%06d.json", rec.Generation))
	return writeImmutableFile(target, data, 0o644)
}

func (s *Store) verifiedReceiptPath(contactID, envelopeDigest string) string {
	hexPart := strings.TrimPrefix(envelopeDigest, "sha256:")
	return filepath.Join(s.dir, verifiedDirName, contactID+"__"+hexPart+".json")
}

func (s *Store) readVerifiedReceipt(contactID, envelopeDigest string) (*verifiedReceipt, error) {
	if err := validateSafeID(contactID); err != nil {
		return nil, err
	}
	if err := validateSHA256Digest(envelopeDigest); err != nil {
		return nil, err
	}
	path := s.verifiedReceiptPath(contactID, envelopeDigest)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("keyring: read verified receipt: %w", err)
	}
	var vr verifiedReceipt
	if err := decodeStrictJSON(data, &vr); err != nil {
		return nil, fmt.Errorf("%w: invalid verified receipt: %v", ErrInvalidKeyring, err)
	}
	if vr.Schema != VerifiedReceiptSchema || vr.ContactID != contactID || vr.EnvelopeDigest != envelopeDigest {
		return nil, fmt.Errorf("%w: verified receipt mismatch", ErrInvalidKeyring)
	}
	return &vr, nil
}

func loadKeyringState(path string) (*keyringState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st keyringState
	if err := decodeStrictJSON(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func loadCheckpointFile(path string) (*Checkpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cp Checkpoint
	if err := decodeStrictJSON(data, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

func cloneState(st *keyringState) *keyringState {
	if st == nil {
		return nil
	}
	cp := *st
	if st.LegacyMigratedAt != nil {
		t := *st.LegacyMigratedAt
		cp.LegacyMigratedAt = &t
	}
	cp.Contacts = make(map[string]*contactRecord, len(st.Contacts))
	for id, rec := range st.Contacts {
		recCopy := *rec
		recCopy.Generations = make([]GenerationRecord, len(rec.Generations))
		for i, g := range rec.Generations {
			gCopy := g
			if g.SupersededAt != nil {
				t := *g.SupersededAt
				gCopy.SupersededAt = &t
			}
			if g.RevokedAt != nil {
				t := *g.RevokedAt
				gCopy.RevokedAt = &t
			}
			if g.OperatorConfirmation != nil {
				oc := *g.OperatorConfirmation
				gCopy.OperatorConfirmation = &oc
			}
			recCopy.Generations[i] = gCopy
		}
		cp.Contacts[id] = &recCopy
	}
	return &cp
}

func cloneCheckpoint(cp *Checkpoint) Checkpoint {
	out := *cp
	out.Contacts = make(map[string]ContactCheckpoint, len(cp.Contacts))
	for k, v := range cp.Contacts {
		vCopy := v
		if len(v.RevokedGenerations) > 0 {
			vCopy.RevokedGenerations = append([]uint64(nil), v.RevokedGenerations...)
		}
		out.Contacts[k] = vCopy
	}
	return out
}

func marshalPrettyJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeImmutableFile(target string, data []byte, perm os.FileMode) error {
	err := writeFileAtomic(target, data, perm, false)
	if err == nil {
		return nil
	}
	if !errors.Is(err, posta.ErrAlreadyExists) {
		return err
	}
	existing, readErr := os.ReadFile(target)
	if readErr != nil {
		return fmt.Errorf("keyring: read existing immutable file: %w", readErr)
	}
	if bytes.Equal(existing, data) {
		return nil
	}
	return fmt.Errorf("%w: immutable history artifact %s already exists with different content",
		ErrInvalidKeyring, filepath.Base(target))
}

func writeFileAtomic(target string, data []byte, perm os.FileMode, overwrite bool) error {
	dir := filepath.Dir(target)
	tmpFile, err := os.CreateTemp(dir, ".keyring-tmp-*")
	if err != nil {
		return fmt.Errorf("keyring: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("keyring: chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("keyring: write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("keyring: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("keyring: close temp file: %w", err)
	}

	if overwrite {
		if err := os.Rename(tmpPath, target); err != nil {
			return fmt.Errorf("keyring: rename temp file: %w", err)
		}
		cleanup = false
	} else {
		if err := os.Link(tmpPath, target); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", posta.ErrAlreadyExists, filepath.Base(target))
			}
			return fmt.Errorf("keyring: link target file: %w", err)
		}
		_ = os.Remove(tmpPath)
		cleanup = false
	}

	_ = syncDir(dir)
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func dirHasLegacyPinsOnly(dir string) (bool, error) {
	if _, err := os.Stat(filepath.Join(dir, keyringStateFile)); err == nil {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("keyring: read dir: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pub.json") {
			return true, nil
		}
	}
	return false, nil
}

func resolveComparablePath(p string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	// Walk up until an existing path is found so EvalSymlinks handles symlinked parents (e.g. /var -> /private/var on macOS).
	var suffix []string
	cur := abs
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return abs, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func isSameOrSubpath(parent, child string) bool {
	if parent == child {
		return true
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
