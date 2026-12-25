package keyring

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/posta"
)

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copyDirRecursive(%s -> %s): %v", src, dst, err)
	}
}

func TestExternalRollbackDetectionAndTamperResistance(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	krDir := filepath.Join(base, "keyring")
	cpPath := filepath.Join(base, "external-cp", "checkpoint.json")

	store, err := Open(krDir, cpPath, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("PinOutOfBand: %v", err)
	}

	// Snapshot keyring directory at generation 0 (before rotation & revocation).
	backupDir := filepath.Join(base, "backup-gen0")
	copyDirRecursive(t, krDir, backupDir)

	// Advance keyring: rotate 0 -> 1, then revoke gen 1.
	tRot := clk.Advance(10 * time.Minute)
	stmt, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}
	tRev := clk.Advance(5 * time.Minute)
	if _, err := store.RevokeGeneration(RevocationRequest{
		ContactID:    "alice",
		Generation:   1,
		Reason:       "compromised",
		Confirmation: confirmOp("op", "alice", alice1.Public.Fingerprint, "", 1, tRev),
	}); err != nil {
		t.Fatalf("RevokeGeneration: %v", err)
	}

	// Simulate restoring old keyring state backup while external checkpoint remains intact.
	if err := os.RemoveAll(krDir); err != nil {
		t.Fatalf("remove krDir: %v", err)
	}
	copyDirRecursive(t, backupDir, krDir)

	if _, err := Open(krDir, cpPath, Options{Clock: clk.Now}); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("restored backup Open err = %v, want ErrRollbackDetected", err)
	}

	// Also verify deleting external checkpoint for non-empty keyring triggers ErrRollbackDetected.
	krDir2 := filepath.Join(base, "keyring2")
	cpPath2 := filepath.Join(base, "external-cp", "checkpoint2.json")
	store2, err := Open(krDir2, cpPath2, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open store2: %v", err)
	}
	if _, err := store2.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("PinOutOfBand store2: %v", err)
	}
	// Corrupt/tamper keyring state digest at identical seq -> ErrRollbackDetected.
	statePath2 := filepath.Join(krDir2, keyringStateFile)
	origState2, err := os.ReadFile(statePath2)
	if err != nil {
		t.Fatalf("read state2: %v", err)
	}
	tampered := append([]byte(nil), origState2...)
	if err := os.WriteFile(statePath2, append(tampered, ' '), 0o600); err != nil {
		t.Fatalf("write trailing whitespace: %v", err)
	}
	// Corrupting JSON triggers invalid keyring/rollback.
	if err := os.WriteFile(cpPath2, []byte(`{"schema":"posta/keyring-checkpoint/v1","state_seq":999,"state_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}`), 0o600); err != nil {
		t.Fatalf("tamper checkpoint2: %v", err)
	}
	if _, err := Open(krDir2, cpPath2, Options{Clock: clk.Now}); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("tampered checkpoint seq Open err = %v, want ErrRollbackDetected", err)
	}

	if err := os.Remove(cpPath2); err != nil {
		t.Fatalf("remove cpPath2: %v", err)
	}
	if _, err := Open(krDir2, cpPath2, Options{Clock: clk.Now}); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("missing checkpoint Open err = %v, want ErrRollbackDetected", err)
	}
}

func TestCrashRecoveryBetweenStateAndCheckpoint(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	krDir := filepath.Join(base, "keyring")
	cpPath := filepath.Join(base, "external-cp", "checkpoint.json")

	store, err := Open(krDir, cpPath, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	alice0 := mustGenID(t, "alice")
	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("PinOutOfBand: %v", err)
	}

	// Save checkpoint at seq=1 before applying rotation (simulating crash after keyring.json commit at seq=2).
	preCrashCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}

	alice1 := mustGenID(t, "alice")
	tRot := clk.Advance(5 * time.Minute)
	stmt, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// Restore checkpoint to seq=1 while keyring.json is cleanly at seq=2 with matching PrevStateDigest.
	if err := os.WriteFile(cpPath, preCrashCP, 0o600); err != nil {
		t.Fatalf("write pre-crash checkpoint: %v", err)
	}

	recovered, err := Open(krDir, cpPath, Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("crash recovery Open err = %v", err)
	}
	cp, err := recovered.Checkpoint()
	if err != nil || cp.StateSeq != 2 || cp.Contacts["alice"].HighestGeneration != 1 {
		t.Fatalf("unexpected recovered checkpoint: %+v (err=%v)", cp, err)
	}
}

func TestClockRollbackPreventsGraceAndFreshnessBypass(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{
		Clock:              clk.Now,
		DefaultMaxTrustAge: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	bob0 := mustGenID(t, "bob")
	bob1 := mustGenID(t, "bob")
	if _, err := store.PinOutOfBand(bob0.Public, confirmOp("op", "bob", "", bob0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin bob0: %v", err)
	}
	tRot := clk.Advance(10 * time.Minute)
	stmt, err := CreateRotationStatement(bob0, bob1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tRot,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt, confirmOp("op", "bob", bob0.Public.Fingerprint, bob1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// Advance past grace window and trust refresh, then roll clock backwards!
	tPast := clk.Advance(3 * time.Hour)
	if _, err := store.RefreshTrust("bob", TrustRefresh{Source: "sync"}); err != nil {
		t.Fatalf("RefreshTrust: %v", err)
	}
	clk.Set(tPast.Add(-2 * time.Hour))

	if _, err := store.AuthorizeRecipientKey("bob", bob0.Public.Fingerprint, RecipientCheckOptions{GraceWindow: time.Hour}); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("clock rollback AuthorizeRecipientKey err = %v, want ErrClockRollback", err)
	}
	if _, err := store.ActiveKey("bob", CheckOptions{}); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("clock rollback ActiveKey err = %v, want ErrClockRollback", err)
	}
}

func TestScheduledFutureActivationAndConcurrencyRace(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin alice0: %v", err)
	}

	// Schedule rotation activation 30 minutes in the future.
	tNow := clk.Now()
	tFuture := tNow.Add(30 * time.Minute)
	stmt, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tNow,
		ActivatedAt:   tFuture,
		RetiresAt:     tFuture,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tNow)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// Before tFuture: gen 0 active, gen 1 pending.
	if sel, err := store.ActiveKey("alice", CheckOptions{}); err != nil || sel.Generation != 0 {
		t.Fatalf("expected gen 0 active before scheduled time, got %+v err=%v", sel, err)
	}
	if _, err := store.AuthorizeSenderKey("alice", alice1.Public.Fingerprint, SenderCheckOptions{}); !errors.Is(err, ErrKeyNotYetActive) {
		t.Fatalf("pending gen1 err = %v, want ErrKeyNotYetActive", err)
	}

	// At tFuture: gen 1 active, gen 0 retired.
	clk.Set(tFuture)
	if sel, err := store.ActiveKey("alice", CheckOptions{}); err != nil || sel.Generation != 1 {
		t.Fatalf("expected gen 1 active at scheduled time, got %+v err=%v", sel, err)
	}

	// Concurrent reads and writes under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("peer-%d", idx)
			p := mustGenID(t, id)
			if _, err := store.PinOutOfBand(p.Public, confirmOp("op", id, "", p.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
				errs <- err
				return
			}
			for j := 0; j < 5; j++ {
				if _, err := store.ActiveKey(id, CheckOptions{}); err != nil {
					errs <- err
					return
				}
				if _, err := store.RefreshTrust(id, TrustRefresh{Source: "race-test"}); err != nil {
					errs <- err
					return
				}
				if _, err := store.History(id); err != nil {
					errs <- err
					return
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := store.ActiveKey("alice", CheckOptions{}); err != nil {
					errs <- err
					return
				}
				if _, err := store.ListContacts(CheckOptions{}); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent race test error: %v", e)
	}
}

func TestRetiredSenderOverlapCutoffAndCascadeRevocation(t *testing.T) {
	base := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	store, err := Open(filepath.Join(base, "kr"), filepath.Join(base, "cp", "cp.json"), Options{Clock: clk.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice0 := mustGenID(t, "alice")
	alice1 := mustGenID(t, "alice")
	bob0 := mustGenID(t, "bob")

	if _, err := store.PinOutOfBand(alice0.Public, confirmOp("op", "alice", "", alice0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin alice0: %v", err)
	}
	if _, err := store.PinOutOfBand(bob0.Public, confirmOp("op", "bob", "", bob0.Public.Fingerprint, 0, clk.Now()), "oob"); err != nil {
		t.Fatalf("pin bob0: %v", err)
	}

	// Rotate alice 0 -> 1 at 12:10 with RetiresAt = 12:25 (15m cutoff window).
	tRot := clk.Advance(10 * time.Minute)
	tCutoff := tRot.Add(15 * time.Minute)
	stmt, err := CreateRotationStatement(alice0, alice1, RotationOptions{
		OldGeneration: 0,
		NewGeneration: 1,
		IssuedAt:      tRot,
		ActivatedAt:   tRot,
		RetiresAt:     tCutoff,
	})
	if err != nil {
		t.Fatalf("CreateRotationStatement: %v", err)
	}
	if _, err := store.ApplyRotation(stmt, confirmOp("op", "alice", alice0.Public.Fingerprint, alice1.Public.Fingerprint, 1, tRot)); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// ActiveKey selects ONLY alice1.
	if sel, err := store.ActiveKey("alice", CheckOptions{}); err != nil || sel.Generation != 1 {
		t.Fatalf("ActiveKey = %+v, err=%v", sel, err)
	}

	// Arrival at 12:20 (before 12:25 cutoff) is admitted and recorded as locally verified pre-cutoff.
	tBeforeCutoff := clk.Advance(10 * time.Minute) // 12:20
	envWithinCutoff, err := posta.Seal(alice0, bob0.Public, sampleInv("inv-within-cutoff"), posta.SealOptions{
		Now: tBeforeCutoff,
		TTL: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal envWithinCutoff: %v", err)
	}
	decWithin, err := store.CheckSenderEnvelope(envWithinCutoff, SenderCheckOptions{})
	if err != nil || !decWithin.Allowed {
		t.Fatalf("CheckSenderEnvelope within cutoff: dec=%+v err=%v", decWithin, err)
	}
	withinDigest, _ := envWithinCutoff.Digest()
	if err := store.RecordPreCutoffVerification("alice", alice0.Public.Fingerprint, withinDigest, tBeforeCutoff); err != nil {
		t.Fatalf("RecordPreCutoffVerification within cutoff: %v", err)
	}

	// Advance past cutoff to 12:30:
	// - envWithinCutoff remains openable (PreCutoffVerified = true).
	// - New late arrival envAfterCutoff (even with CreatedAt = 12:15 < 12:25) is rejected (ErrReissueRequired).
	clk.Advance(10 * time.Minute) // 12:30
	res, err := store.OpenWithKeyring(envWithinCutoff, []*posta.PrivateIdentity{bob0}, OpenEnvelopeOptions{})
	if err != nil || !res.Sender.PreCutoffVerified {
		t.Fatalf("OpenWithKeyring pre-cutoff after cutoff: res=%+v err=%v", res, err)
	}
	envAfterCutoff, err := posta.Seal(alice0, bob0.Public, sampleInv("inv-after-cutoff"), posta.SealOptions{
		Now: tRot.Add(5 * time.Minute), // forged/backdated sender CreatedAt before cutoff
		TTL: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal envAfterCutoff: %v", err)
	}
	if _, err := store.OpenWithKeyring(envAfterCutoff, []*posta.PrivateIdentity{bob0}, OpenEnvelopeOptions{}); !errors.Is(err, ErrReissueRequired) {
		t.Fatalf("late arrival past cutoff err = %v, want ErrReissueRequired", err)
	}

	// Cascade revocation from gen 0 revokes both gen 0 and gen 1 and sets RequiresRePin.
	tRev := clk.Advance(time.Minute)
	if _, err := store.RevokeGeneration(RevocationRequest{
		ContactID:         "alice",
		Generation:        0,
		Reason:            "gen0 compromised prior to rotation",
		CascadeSubsequent: true,
		Confirmation:      confirmOp("op", "alice", alice0.Public.Fingerprint, "", 0, tRev),
	}); err != nil {
		t.Fatalf("RevokeGeneration cascade: %v", err)
	}
	cs, err := store.InspectContact("alice", CheckOptions{})
	if err != nil || !cs.RequiresRePin || cs.HasActive || cs.Generations[0].Status != StatusRevoked || cs.Generations[1].Status != StatusRevoked {
		t.Fatalf("unexpected InspectContact after cascade revoke: %+v (err=%v)", cs, err)
	}

	// RevokeContact on bob revokes all generations and blocks ActiveKey.
	if recs, err := store.RevokeContact("bob", "bob device lost", confirmOp("op", "bob", "", "", 0, tRev)); err != nil || len(recs) != 1 {
		t.Fatalf("RevokeContact bob: recs=%+v err=%v", recs, err)
	}
	if _, err := store.ActiveKey("bob", CheckOptions{}); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("ActiveKey bob after RevokeContact err = %v, want ErrKeyRevoked", err)
	}
}
