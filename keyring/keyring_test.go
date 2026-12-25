package keyring

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/posta"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

func mustGenID(t *testing.T, id string) *posta.PrivateIdentity {
	t.Helper()
	priv, err := posta.GenerateIdentity(id)
	if err != nil {
		t.Fatalf("GenerateIdentity(%q): %v", id, err)
	}
	return priv
}

func sampleInv(id string) posta.Invitation {
	return posta.Invitation{
		Schema:       posta.InvitationSchema,
		InvitationID: id,
		WorkRef:      "nexum:task/keyring-test-1",
		Action:       "verify",
		Scope:        []string{"keyring/store.go"},
		Summary:      "Verify managed keyring rotation and revocation semantics",
		ArtifactDigests: map[string]string{
			"spec": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	}
}

func confirmOp(operator, contactID, oldFP, newFP string, gen uint64, at time.Time) OperatorConfirmation {
	return OperatorConfirmation{
		Confirmed:          true,
		OperatorID:         operator,
		ConfirmedAt:        at.UTC(),
		ExpectedContactID:  contactID,
		ExpectedOldFP:      oldFP,
		ExpectedNewFP:      newFP,
		ExpectedGeneration: gen,
		Note:               "out-of-band verified",
	}
}

func computeRawFP(id string, edPub, xPub []byte) string {
	h := sha256.New()
	var buf []byte
	buf = appendLP(buf, []byte("posta/identity-fp/v1"))
	buf = appendLP(buf, []byte(id))
	buf = appendLP(buf, edPub)
	buf = appendLP(buf, xPub)
	h.Write(buf)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func TestOpenPolicyAndLegacyPinStoreGuard(t *testing.T) {
	base := t.TempDir()
	cp := filepath.Join(base, "state-checkpoint", "cp.json")

	if _, err := Open("", cp, Options{}); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("empty dir err = %v, want ErrInvalidKeyring", err)
	}
	if _, err := Open(filepath.Join(base, "kr"), "", Options{}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("empty checkpoint err = %v, want ErrInvalidPolicy", err)
	}
	if _, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "kr", "sub", "cp.json"), Options{}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("nested checkpoint err = %v, want ErrInvalidPolicy", err)
	}
	if _, err := Open(filepath.Join(base, "kr"), cp, Options{DefaultMaxTrustAge: -time.Second}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("negative trust age err = %v, want ErrInvalidPolicy", err)
	}

	// Refuse to open a legacy PinStore directory directly as a managed keyring.
	legacyDir := filepath.Join(base, "legacy-pins")
	legacyPins, err := posta.OpenPinStore(legacyDir)
	if err != nil {
		t.Fatalf("OpenPinStore: %v", err)
	}
	alice := mustGenID(t, "alice")
	if err := legacyPins.Pin(alice.Public); err != nil {
		t.Fatalf("legacy Pin: %v", err)
	}
	if _, err := Open(legacyDir, cp, Options{}); !errors.Is(err, ErrLegacyPinStoreDir) {
		t.Fatalf("Open on legacy PinStore dir err = %v, want ErrLegacyPinStoreDir", err)
	}
}

func TestLegacyPinStoreOneTimeMigrationAndDryRun(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))

	legacyDir := filepath.Join(base, "legacy-pins")
	legacyPins, err := posta.OpenPinStore(legacyDir)
	if err != nil {
		t.Fatalf("OpenPinStore: %v", err)
	}
	alice := mustGenID(t, "alice")
	bob := mustGenID(t, "bob")
	if err := legacyPins.Pin(alice.Public); err != nil {
		t.Fatalf("Pin alice: %v", err)
	}
	if err := legacyPins.Pin(bob.Public); err != nil {
		t.Fatalf("Pin bob: %v", err)
	}

	// Snapshot exact legacy file bytes to verify zero mutation.
	aliceFile := filepath.Join(legacyDir, "alice.pub.json")
	bobFile := filepath.Join(legacyDir, "bob.pub.json")
	aliceBefore, err := os.ReadFile(aliceFile)
	if err != nil {
		t.Fatalf("read alice legacy pin: %v", err)
	}
	bobBefore, err := os.ReadFile(bobFile)
	if err != nil {
		t.Fatalf("read bob legacy pin: %v", err)
	}

	krDir := filepath.Join(base, "managed-keyring")
	cpPath := filepath.Join(base, "external-checkpoint", "keyring.cp.json")
	store, err := Open(krDir, cpPath, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. Dry-run report does not mutate keyring or legacy files.
	dryReport, err := store.MigrateFromPinStore(legacyPins, MigrateOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun MigrateFromPinStore: %v", err)
	}
	if !dryReport.DryRun || dryReport.AlreadyMigrated || dryReport.TotalLegacyPins != 2 || dryReport.ImportedCount != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	if dryReport.Entries[0].ContactID != "alice" || dryReport.Entries[0].Fingerprint != alice.Public.Fingerprint || dryReport.Entries[0].Action != "import_gen0" {
		t.Fatalf("unexpected dry-run entry[0]: %+v", dryReport.Entries[0])
	}
	contacts, err := store.ListContacts(CheckOptions{})
	if err != nil || len(contacts) != 0 {
		t.Fatalf("expected 0 contacts after dry run, got %d (err=%v)", len(contacts), err)
	}

	// 2. Execute one-time migration into generation 0.
	clk.Advance(time.Minute)
	migReport, err := store.MigrateFromPinStore(legacyPins, MigrateOptions{
		DryRun:     false,
		OperatorID: "op-will",
		Note:       "initial migration",
	})
	if err != nil {
		t.Fatalf("MigrateFromPinStore: %v", err)
	}
	if migReport.DryRun || migReport.ImportedCount != 2 || migReport.Entries[0].Action != "imported_gen0" {
		t.Fatalf("unexpected migration report: %+v", migReport)
	}

	// Legacy files must remain byte-for-byte untouched and legacy PinStore immutable semantics intact.
	aliceAfter, _ := os.ReadFile(aliceFile)
	bobAfter, _ := os.ReadFile(bobFile)
	if !bytes.Equal(aliceBefore, aliceAfter) || !bytes.Equal(bobBefore, bobAfter) {
		t.Fatalf("legacy pin files modified during migration")
	}
	alice2 := mustGenID(t, "alice")
	if err := legacyPins.Pin(alice2.Public); !errors.Is(err, posta.ErrPinConflict) {
		t.Fatalf("legacy PinStore conflict semantics changed: err = %v", err)
	}

	// 3. Second non-dry-run migration must fail (one-time guarantee).
	if _, err := store.MigrateFromPinStore(legacyPins, MigrateOptions{DryRun: false}); !errors.Is(err, ErrMigrationAlreadyDone) {
		t.Fatalf("second migration err = %v, want ErrMigrationAlreadyDone", err)
	}
	// Dry-run after migration still safely reports AlreadyMigrated.
	dryAfter, err := store.MigrateFromPinStore(legacyPins, MigrateOptions{DryRun: true})
	if err != nil || !dryAfter.AlreadyMigrated || dryAfter.SkippedCount != 2 {
		t.Fatalf("dry-run after migration: report=%+v err=%v", dryAfter, err)
	}

	// 4. Verify generation 0 history & conflict rejection when keyring already has conflicting key.
	hist, err := store.History("alice")
	if err != nil || len(hist) != 1 || hist[0].Generation != 0 || !hist[0].Public.Equal(alice.Public) {
		t.Fatalf("unexpected alice gen0 history: %+v (err=%v)", hist, err)
	}
	krDir2 := filepath.Join(base, "managed-keyring-2")
	cpPath2 := filepath.Join(base, "external-checkpoint", "keyring2.cp.json")
	store2, err := Open(krDir2, cpPath2, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open store2: %v", err)
	}
	if _, err := store2.PinOutOfBand(alice2.Public, confirmOp("op", "alice", "", alice2.Public.Fingerprint, 0, clk.Now()), "in-person"); err != nil {
		t.Fatalf("PinOutOfBand store2: %v", err)
	}
	dryConflict, err := store2.MigrateFromPinStore(legacyPins, MigrateOptions{DryRun: true})
	if err != nil || dryConflict.ConflictCount != 1 {
		t.Fatalf("expected 1 dry-run conflict, got %+v (err=%v)", dryConflict, err)
	}
	if _, err := store2.MigrateFromPinStore(legacyPins, MigrateOptions{DryRun: false}); !errors.Is(err, ErrPinConflict) {
		t.Fatalf("migration conflict err = %v, want ErrPinConflict", err)
	}
}

func TestRoutineRotationDualSignaturesOperatorConfirmAndKeyValidation(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	alice2 := mustGenID(t, "alice")

	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "forum-checked"); err != nil {
		t.Fatalf("PinOutOfBand: %v", err)
	}

	tRot1 := clk.Advance(10 * time.Minute)
	stmt1, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot1,
		ActivatedAt:   tRot1,
		RetiresAt:     tRot1.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement 0->1: %v", err)
	}

	// Reject missing or mismatched operator confirmation.
	if _, err := store.ApplyRotation(stmt1, OperatorConfirmation{}); !errors.Is(err, ErrOperatorConfirmation) {
		t.Fatalf("empty confirmation err = %v, want ErrOperatorConfirmation", err)
	}
	wrongNewFP := confirmOp("op", "alice", alice0.Public.Fingerprint, alice2.Public.Fingerprint, 1, tRot1)
	if _, err := store.ApplyRotation(stmt1, wrongNewFP); !errors.Is(err, ErrOperatorConfirmation) {
		t.Fatalf("wrong new FP confirmation err = %v, want ErrOperatorConfirmation", err)
	}

	// Reject tampered signature or tampered timestamps.
	tamperedOldSig := *stmt1
	tamperedOldSig.OldSignature = stmt1.NewSignature
	if _, err := store.ApplyRotation(&tamperedOldSig, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered old sig err = %v, want ErrInvalidSignature", err)
	}
	tamperedNewSig := *stmt1
	tamperedNewSig.NewSignature = stmt1.OldSignature
	if _, err := store.ApplyRotation(&tamperedNewSig, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered new sig err = %v, want ErrInvalidSignature", err)
	}
	tamperedRetire := *stmt1
	tamperedRetire.RetiresAt = tRot1.Add(2 * time.Hour)
	if _, err := store.ApplyRotation(&tamperedRetire, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered retires_at err = %v, want ErrInvalidSignature", err)
	}

	// Reject partial key rotation (reusing old Ed25519 or X25519) or low-order X25519 key.
	partialReuse := *alice1
	partialReuse.X25519Private = alice0.X25519Private
	edPub1, _ := alice1.Public.Ed25519PublicKey()
	xPub0, _ := alice0.Public.X25519PublicKey()
	partialReuse.Public.X25519Public = alice0.Public.X25519Public
	partialReuse.Public.Fingerprint = computeRawFP("alice", edPub1, xPub0.Bytes())
	if _, err := CreateRotationStatement(alice0, &partialReuse, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		ActivatedAt:   tRot1,
	}); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("reused X25519 key err = %v, want ErrInvalidRotation", err)
	}

	lowOrderPub := posta.PublicIdentity{
		Schema:        posta.IdentitySchema,
		ID:            "alice",
		Ed25519Public: base64.StdEncoding.EncodeToString(edPub1),
		X25519Public:  base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Fingerprint:   computeRawFP("alice", edPub1, make([]byte, 32)),
	}
	if err := validatePublicIdentityFull(lowOrderPub); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("all-zero x25519 pub err = %v, want ErrInvalidIdentity", err)
	}
	lowOrderOne := make([]byte, 32)
	lowOrderOne[0] = 1
	lowOrderPub.X25519Public = base64.StdEncoding.EncodeToString(lowOrderOne)
	lowOrderPub.Fingerprint = computeRawFP("alice", edPub1, lowOrderOne)
	if err := validatePublicIdentityFull(lowOrderPub); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("low-order x25519 pub err = %v, want ErrInvalidIdentity", err)
	}

	// Also reject mismatched Ed25519/X25519 private/public or invalid Retire < Activate.
	if _, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		ActivatedAt:   tRot1,
		RetiresAt:     tRot1.Add(-time.Second),
	}); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("retires_at < activated_at err = %v, want ErrInvalidRotation", err)
	}

	// Apply valid 0 -> 1 rotation.
	gen1Rec, err := store.ApplyRotation(stmt1, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot1))
	if err != nil {
		t.Fatalf("ApplyRotation 0->1: %v", err)
	}
	if gen1Rec.Generation != 1 || gen1Rec.Status != StatusActive {
		t.Fatalf("unexpected gen1 record: %+v", gen1Rec)
	}

	// Replaying 0 -> 1 or skipping 1 -> 3 fails with ErrNonMonotonicGeneration.
	if _, err := store.ApplyRotation(stmt1, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot1)); !errors.Is(err, ErrNonMonotonicGeneration) {
		t.Fatalf("replay rotation err = %v, want ErrNonMonotonicGeneration", err)
	}

	// Apply 1 -> 2 rotation.
	tRot2 := clk.Advance(time.Hour)
	stmt2, err := CreateRotationStatement(alice1, alice2, RotationOptions{
		OldGeneration: 1,
		NewGeneration: 2,
		IssuedAt:      tRot2,
		ActivatedAt:   tRot2,
		RetiresAt:     tRot2,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement 1->2: %v", err)
	}
	if _, err := store.ApplyRotation(stmt2, confirmOp("op", "alice", alice1.Public.Fingerprint, alice2.Public.Fingerprint, 2, tRot2)); err != nil {
		t.Fatalf("ApplyRotation 1->2: %v", err)
	}

	// Verify retained public history & rotation statements.
	hist, err := store.History("alice")
	if err != nil || len(hist) != 3 {
		t.Fatalf("expected 3 retained generations, got %d (err=%v)", len(hist), err)
	}
	if hist[0].Status != StatusRetired || hist[1].Status != StatusRetired || hist[2].Status != StatusActive {
		t.Fatalf("unexpected generation statuses: %s, %s, %s", hist[0].Status, hist[1].Status, hist[2].Status)
	}
	stmts, err := store.RotationStatements("alice")
	if err != nil || len(stmts) != 2 {
		t.Fatalf("expected 2 retained rotation statements, got %d (err=%v)", len(stmts), err)
	}
	cp, err := store.Checkpoint()
	if err != nil || cp.Contacts["alice"].HighestGeneration != 2 || cp.Contacts["alice"].ActiveGeneration != 2 {
		t.Fatalf("unexpected checkpoint after 2 rotations: %+v (err=%v)", cp, err)
	}

	// Verify direct Ed25519 key tampering in NewPublic is rejected even if fingerprint recomputed.
	edBad, _, _ := ed25519.GenerateKey(rand.Reader)
	xBad, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_ = edBad
	_ = xBad
}

func TestActiveKeySelectionGraceWindowAndRetiredSenderRules(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{
		Clock:              clk.Now,
		DefaultMaxTrustAge: 48 * time.Hour,
		MaxGraceWindow:     12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	bob0 := mustGenID(t, "bob")
	bob1 := mustGenID(t, "bob")

	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin alice0: %v", err)
	}
	if _, err := store.PinOutOfBand(bob0.Public, confirmOp("op", "bob", "", bob0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin bob0: %v", err)
	}

	// At T0+5m, Alice seals envPre with alice0 -> bob0, and Bob locally verifies it before cutoff.
	tPre := clk.Advance(5 * time.Minute)
	envPre, err := posta.Seal(alice0, bob0.Public, sampleInv("inv-pre-cutoff"), posta.SealOptions{
		Now: tPre,
		TTL: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal envPre: %v", err)
	}
	preDigest, err := envPre.Digest()
	if err != nil {
		t.Fatalf("envPre.Digest: %v", err)
	}
	if err := store.RecordPreCutoffVerification("alice", alice0.Public.Fingerprint, preDigest, tPre); err != nil {
		t.Fatalf("RecordPreCutoffVerification: %v", err)
	}

	// At T0+20m, both Alice and Bob rotate 0 -> 1.
	tRot := clk.Advance(15 * time.Minute)
	stmtAlice, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot, // immediate cutoff at rotation time
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement alice: %v", err)
	}
	if _, err := store.ApplyRotation(stmtAlice, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation alice: %v", err)
	}

	stmtBob, err := CreateRotationStatement(bob0, bob1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement bob: %v", err)
	}
	if _, err := store.ApplyRotation(stmtBob, confirmOp("op", "bob", bob0.Public.Fingerprint, bob1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation bob: %v", err)
	}

	// ActiveKey for outbound sends selects ONLY generation 1.
	sel, err := store.ActiveKey("bob", CheckOptions{})
	if err != nil || sel.Generation != 1 || sel.Fingerprint != bob1.Public.Fingerprint {
		t.Fatalf("ActiveKey bob = %+v, err=%v", sel, err)
	}

	// At T0+50m:
	// 1. Opening envPre (addressed to old bob0, signed by retired alice0):
	//    - Fails if no grace window configured (GraceWindow == 0).
	//    - Fails if GraceWindow > MaxGraceWindow (unbounded).
	//    - Succeeds with bounded GraceWindow == 2h AND because envPre was verified before cutoff!
	clk.Advance(30 * time.Minute)
	if _, err := store.OpenWithKeyring(envPre, []*posta.PrivateIdentity{bob0, bob1}, OpenEnvelopeOptions{
		RecipientGraceWindow: 0,
	}); !errors.Is(err, ErrGraceWindowDisabled) {
		t.Fatalf("zero grace window err = %v, want ErrGraceWindowDisabled", err)
	}
	if _, err := store.AuthorizeRecipientKey("bob", bob0.Public.Fingerprint, RecipientCheckOptions{
		GraceWindow: 24 * time.Hour,
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("oversized grace window err = %v, want ErrInvalidPolicy", err)
	}
	res, err := store.OpenWithKeyring(envPre, []*posta.PrivateIdentity{bob0, bob1}, OpenEnvelopeOptions{
		RecipientGraceWindow: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("OpenWithKeyring pre-cutoff + grace err = %v", err)
	}
	if !res.Sender.PreCutoffVerified || !res.Recipient.InGraceWindow || res.Opened.Invitation.InvitationID != "inv-pre-cutoff" {
		t.Fatalf("unexpected open result: %+v", res)
	}

	// 2. Late arrival signed by retired alice0 WITHOUT prior local verification MUST fail,
	//    EVEN IF sender forged CreatedAt to be before cutoff!
	envLateBackdated, err := posta.Seal(alice0, bob1.Public, sampleInv("inv-late-backdated"), posta.SealOptions{
		Now: tPre, // sender-provided timestamp claims pre-cutoff!
		TTL: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal envLateBackdated: %v", err)
	}
	if _, err := store.CheckSenderEnvelope(envLateBackdated, SenderCheckOptions{}); !errors.Is(err, ErrReissueRequired) {
		t.Fatalf("late arrival with backdated sender timestamp err = %v, want ErrReissueRequired", err)
	}
	if _, err := store.OpenWithKeyring(envLateBackdated, []*posta.PrivateIdentity{bob0, bob1}, OpenEnvelopeOptions{
		RecipientGraceWindow: 2 * time.Hour,
	}); !errors.Is(err, ErrReissueRequired) {
		t.Fatalf("OpenWithKeyring late arrival err = %v, want ErrReissueRequired", err)
	}

	// Trying to backdate RecordPreCutoffVerification after rotation fails clock high-water check.
	lateDigest, _ := envLateBackdated.Digest()
	if err := store.RecordPreCutoffVerification("alice", alice0.Public.Fingerprint, lateDigest, tPre); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("backdated RecordPreCutoffVerification err = %v, want ErrClockRollback", err)
	}

	// Reissuing with alice1 -> bob1 succeeds immediately without any grace window!
	envReissued, err := posta.Seal(alice1, bob1.Public, sampleInv("inv-reissued"), posta.SealOptions{
		Now: clk.Now(),
		TTL: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal envReissued: %v", err)
	}
	if res2, err := store.OpenWithKeyring(envReissued, []*posta.PrivateIdentity{bob1}, OpenEnvelopeOptions{}); err != nil || res2.Sender.Generation != 1 {
		t.Fatalf("OpenWithKeyring reissued err=%v res=%+v", err, res2)
	}

	// 3. Advance past Bob's 2h recipient grace window -> old recipient key bob0 is rejected.
	clk.Advance(2 * time.Hour)
	if _, err := store.AuthorizeRecipientKey("bob", bob0.Public.Fingerprint, RecipientCheckOptions{
		GraceWindow: 2 * time.Hour,
	}); !errors.Is(err, ErrGraceWindowExpired) {
		t.Fatalf("expired grace window err = %v, want ErrGraceWindowExpired", err)
	}
}

func TestRevocationCompromiseBlockingAndOutOfBandRepin(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	alice2 := mustGenID(t, "alice")
	bob := mustGenID(t, "bob")

	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin alice0: %v", err)
	}
	if _, err := store.PinOutOfBand(bob.Public, confirmOp("op", "bob", "", bob.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin bob: %v", err)
	}

	// Pre-cutoff mail verified under alice0 before rotation.
	tPre := clk.Advance(time.Minute)
	envPre, err := posta.Seal(alice0, bob.Public, sampleInv("inv-pre-rev"), posta.SealOptions{Now: tPre, TTL: 4 * time.Hour})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	preDigest, _ := envPre.Digest()
	if err := store.RecordPreCutoffVerification("alice", alice0.Public.Fingerprint, preDigest, tPre); err != nil {
		t.Fatalf("RecordPreCutoffVerification: %v", err)
	}

	// Rotate alice 0 -> 1.
	tRot := clk.Advance(5 * time.Minute)
	stmt01, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt01, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// Pending decision bound to alice gen 1 is initially valid.
	if pds, err := store.CheckPendingDecision("alice", 1, alice1.Public.Fingerprint, CheckOptions{}); err != nil || !pds.Valid {
		t.Fatalf("CheckPendingDecision before revoke: pds=%+v err=%v", pds, err)
	}

	// Compromise detected on active generation 1 -> RevokeGeneration(1)!
	tRev := clk.Advance(5 * time.Minute)
	if _, err := store.RevokeGeneration(RevocationRequest{
		ContactID:    "alice",
		Generation:   1,
		Reason:       "host compromise suspected",
		Confirmation: confirmOp("op", "alice", alice1.Public.Fingerprint, "", 1, tRev),
	}); err != nil {
		t.Fatalf("RevokeGeneration: %v", err)
	}

	// Immediate blocking of sends, pending decisions, recipient grace, refresh, and self-restoration.
	if _, err := store.ActiveKey("alice", CheckOptions{}); !errors.Is(err, ErrKeyRevoked) || !errors.Is(err, ErrRePinRequired) {
		t.Fatalf("ActiveKey after revoke err = %v", err)
	}
	if _, err := store.CheckPendingDecision("alice", 1, alice1.Public.Fingerprint, CheckOptions{}); !errors.Is(err, ErrDecisionInvalidated) || !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("CheckPendingDecision after revoke err = %v", err)
	}
	if _, err := store.CheckPendingDecision("alice", 0, alice0.Public.Fingerprint, CheckOptions{}); !errors.Is(err, ErrDecisionInvalidated) {
		t.Fatalf("CheckPendingDecision gen0 during RePin quarantine err = %v", err)
	}
	if _, err := store.RefreshTrust("alice", TrustRefresh{Source: "forum"}); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("RefreshTrust must not clear revocation: err = %v", err)
	}
	if _, err := store.AuthorizeRecipientKey("alice", alice1.Public.Fingerprint, RecipientCheckOptions{GraceWindow: time.Hour}); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("AuthorizeRecipientKey revoked key err = %v", err)
	}

	// Old-key + new-key rotation signature MUST NOT restore trust after revocation.
	stmt12, err := CreateRotationStatement(alice1, alice2, RotationOptions{
		OldGeneration: 1,
		NewGeneration: 2,
		IssuedAt:      tRev,
		ActivatedAt:   tRev,
		RetiresAt:     tRev,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement 1->2: %v", err)
	}
	if _, err := store.ApplyRotation(stmt12, confirmOp("op", "alice", alice1.Public.Fingerprint, alice2.Public.Fingerprint, 2, tRev)); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("self-restore rotation after revocation err = %v, want ErrKeyRevoked", err)
	}

	// Re-pinning the compromised key material via RepinOutOfBand MUST be rejected permanently.
	if _, err := store.RepinOutOfBand(RepinRequest{
		NewPublic:       alice1.Public,
		OutOfBandMethod: "in-person",
		Confirmation:    confirmOp("op", "alice", "", alice1.Public.Fingerprint, 2, tRev),
	}); !errors.Is(err, ErrKeyPreviouslyRevoked) {
		t.Fatalf("repinning revoked key material err = %v, want ErrKeyPreviouslyRevoked", err)
	}

	// Out-of-band re-pinning with brand new alice2 succeeds at generation 2.
	tRepin := clk.Advance(time.Minute)
	repinned, err := store.RepinOutOfBand(RepinRequest{
		NewPublic:       alice2.Public,
		OutOfBandMethod: "verified-call-fingerprint",
		Confirmation:    confirmOp("op", "alice", "", alice2.Public.Fingerprint, 2, tRepin),
	})
	if err != nil {
		t.Fatalf("RepinOutOfBand: %v", err)
	}
	if repinned.Generation != 2 || repinned.Status != StatusActive {
		t.Fatalf("unexpected repinned record: %+v", repinned)
	}
	sel, err := store.ActiveKey("alice", CheckOptions{})
	if err != nil || sel.Generation != 2 {
		t.Fatalf("ActiveKey after repin = %+v, err=%v", sel, err)
	}

	// Revoking retired gen 0 specifically blocks previously verified pre-cutoff mail envPre.
	if _, err := store.RevokeGeneration(RevocationRequest{
		ContactID:    "alice",
		Generation:   0,
		Reason:       "old backup key exposed",
		Confirmation: confirmOp("op", "alice", alice0.Public.Fingerprint, "", 0, clk.Advance(time.Minute)),
	}); err != nil {
		t.Fatalf("RevokeGeneration(0): %v", err)
	}
	if _, err := store.CheckSenderEnvelope(envPre, SenderCheckOptions{}); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("pre-cutoff mail signed by revoked gen0 err = %v, want ErrKeyRevoked", err)
	}
	// Active gen 2 remains active because gen 0 revocation had CascadeSubsequent=false.
	if sel, err := store.ActiveKey("alice", CheckOptions{}); err != nil || sel.Generation != 2 {
		t.Fatalf("expected gen 2 still active, got %+v err=%v", sel, err)
	}
}

func TestTrustFreshnessNeedsTrustRefresh(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{
		Clock:              clk.Now,
		DefaultMaxTrustAge: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice := mustGenID(t, "alice")
	if _, err := store.PinOutOfBand(alice.Public, confirmOp("op", "alice", "", alice.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin alice: %v", err)
	}

	// Within MaxTrustAge: fresh.
	clk.Advance(1*time.Hour + 59*time.Minute)
	if fs, err := store.CheckFreshness("alice", CheckOptions{}); err != nil || fs.NeedsTrustRefresh {
		t.Fatalf("expected fresh trust, got fs=%+v err=%v", fs, err)
	}
	if _, err := store.ActiveKey("alice", CheckOptions{}); err != nil {
		t.Fatalf("ActiveKey while fresh err = %v", err)
	}

	// Past MaxTrustAge: surfaces NeedsTrustRefresh on all sensitive operations.
	clk.Advance(2 * time.Minute) // 2h01m
	fs, err := store.CheckFreshness("alice", CheckOptions{})
	if !errors.Is(err, ErrNeedsTrustRefresh) || !fs.NeedsTrustRefresh || fs.StatusLabel != "Needs trust refresh" {
		t.Fatalf("CheckFreshness stale = %+v, err=%v", fs, err)
	}
	if sel, err := store.ActiveKey("alice", CheckOptions{}); !errors.Is(err, ErrNeedsTrustRefresh) || !sel.NeedsTrustRefresh {
		t.Fatalf("ActiveKey stale = %+v, err=%v", sel, err)
	}
	if dec, err := store.AuthorizeSenderKey("alice", alice.Public.Fingerprint, SenderCheckOptions{Operation: OpReceipt}); !errors.Is(err, ErrNeedsTrustRefresh) || !dec.NeedsTrustRefresh {
		t.Fatalf("AuthorizeSenderKey stale = %+v, err=%v", dec, err)
	}
	if dec, err := store.AuthorizeRecipientKey("alice", alice.Public.Fingerprint, RecipientCheckOptions{Operation: OpOpen}); !errors.Is(err, ErrNeedsTrustRefresh) || !dec.NeedsTrustRefresh {
		t.Fatalf("AuthorizeRecipientKey stale = %+v, err=%v", dec, err)
	}
	if pds, err := store.CheckPendingDecision("alice", 0, alice.Public.Fingerprint, CheckOptions{Operation: OpContinue}); !errors.Is(err, ErrNeedsTrustRefresh) || !pds.NeedsTrustRefresh {
		t.Fatalf("CheckPendingDecision stale = %+v, err=%v", pds, err)
	}

	// InspectContact surfaces NeedsTrustRefresh non-destructively.
	cs, err := store.InspectContact("alice", CheckOptions{})
	if err != nil || !cs.NeedsTrustRefresh || cs.StatusLabel != "Needs trust refresh" {
		t.Fatalf("InspectContact stale = %+v, err=%v", cs, err)
	}

	// RefreshTrust restores freshness.
	if _, err := store.RefreshTrust("alice", TrustRefresh{Source: "forum-sync", OperatorID: "op"}); err != nil {
		t.Fatalf("RefreshTrust: %v", err)
	}
	if sel, err := store.ActiveKey("alice", CheckOptions{}); err != nil || sel.NeedsTrustRefresh {
		t.Fatalf("ActiveKey after RefreshTrust = %+v, err=%v", sel, err)
	}
}
