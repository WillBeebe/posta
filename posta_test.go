package posta

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleInvitation(id string) Invitation {
	return Invitation{
		Schema:       InvitationSchema,
		InvitationID: id,
		WorkRef:      "nexum:task/verify-posta-42",
		Action:       "verify",
		Scope:        []string{"envelope.go", "mailbox.go"},
		Summary:      "Verify signed mailbox invitation delivery without transcripts",
		ArtifactDigests: map[string]string{
			"brief": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		ReplyMailbox: "local://alice/inbox",
		Constraints: map[string]string{
			"budget_tier": "standard",
			"offline":     "true",
		},
	}
}

func TestIdentityGenerationPersistenceAndPermissions(t *testing.T) {
	dir := t.TempDir()

	id, err := GenerateIdentity("alice-worker.1")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	if err := id.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	privPath := filepath.Join(dir, "alice.priv.json")
	pubPath := filepath.Join(dir, "alice.pub.json")

	if err := SavePrivateIdentity(privPath, id, false); err != nil {
		t.Fatalf("SavePrivateIdentity: %v", err)
	}
	if err := SavePublicIdentity(pubPath, id.Public, false); err != nil {
		t.Fatalf("SavePublicIdentity: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat private key: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("private key mode = %o, want 0600", got)
		}
	}

	// No-overwrite enforcement.
	if err := SavePrivateIdentity(privPath, id, false); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate SavePrivateIdentity err = %v, want ErrAlreadyExists", err)
	}
	if err := SavePublicIdentity(pubPath, id.Public, false); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate SavePublicIdentity err = %v, want ErrAlreadyExists", err)
	}

	loadedPriv, err := LoadPrivateIdentity(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateIdentity: %v", err)
	}
	loadedPub, err := LoadPublicIdentity(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicIdentity: %v", err)
	}
	if !loadedPriv.Public.Equal(loadedPub) {
		t.Fatalf("loaded public identity does not match private identity public bundle")
	}

	// Tampered fingerprint must fail validation.
	badPub := loadedPub
	badPub.Fingerprint = "sha256:" + strings.Repeat("0", 64)
	if err := badPub.Validate(); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("tampered fingerprint err = %v, want ErrInvalidIdentity", err)
	}

	// Mismatched private/public keypair must fail validation.
	other, err := GenerateIdentity("alice-worker.1")
	if err != nil {
		t.Fatalf("GenerateIdentity other: %v", err)
	}
	mixed := *loadedPriv
	mixed.Public = other.Public
	if err := mixed.Validate(); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("mismatched keypair err = %v, want ErrInvalidIdentity", err)
	}

	// Unsafe IDs must be rejected.
	for _, badID := range []string{"", "../escape", ".hidden", "has space", "a/b", "a..b"} {
		if _, err := GenerateIdentity(badID); !errors.Is(err, ErrInvalidIdentity) {
			t.Fatalf("GenerateIdentity(%q) err = %v, want ErrInvalidIdentity", badID, err)
		}
	}
}

func TestPinStoreIsolationAndConflictRejection(t *testing.T) {
	pins, err := OpenPinStore(filepath.Join(t.TempDir(), "pins"))
	if err != nil {
		t.Fatalf("OpenPinStore: %v", err)
	}

	alice1, err := GenerateIdentity("alice")
	if err != nil {
		t.Fatalf("GenerateIdentity alice1: %v", err)
	}
	alice2, err := GenerateIdentity("alice")
	if err != nil {
		t.Fatalf("GenerateIdentity alice2: %v", err)
	}
	bob, err := GenerateIdentity("bob")
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}

	if err := pins.Pin(alice1.Public); err != nil {
		t.Fatalf("Pin alice1: %v", err)
	}
	// Idempotent re-pin of identical key succeeds.
	if err := pins.Pin(alice1.Public); err != nil {
		t.Fatalf("re-pin identical alice1: %v", err)
	}
	// Conflicting key substitution for the same ID must fail.
	if err := pins.Pin(alice2.Public); !errors.Is(err, ErrPinConflict) {
		t.Fatalf("conflicting pin err = %v, want ErrPinConflict", err)
	}

	if err := pins.Pin(bob.Public); err != nil {
		t.Fatalf("Pin bob: %v", err)
	}
	got, err := pins.Lookup("alice")
	if err != nil {
		t.Fatalf("Lookup alice: %v", err)
	}
	if !got.Equal(alice1.Public) {
		t.Fatalf("Lookup returned wrong key")
	}

	if _, err := pins.Lookup("unknown"); !errors.Is(err, ErrPinNotFound) {
		t.Fatalf("Lookup unknown err = %v, want ErrPinNotFound", err)
	}

	all, err := pins.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 2 || all[0].ID != "alice" || all[1].ID != "bob" {
		t.Fatalf("unexpected pin list: %+v", all)
	}
}

func TestSealAndOpenRoundTripFreshNonces(t *testing.T) {
	alice, err := GenerateIdentity("alice")
	if err != nil {
		t.Fatalf("GenerateIdentity alice: %v", err)
	}
	bob, err := GenerateIdentity("bob")
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}

	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	inv := sampleInvitation("inv-roundtrip-1")

	env1, err := Seal(alice, bob.Public, inv, SealOptions{Now: now, TTL: 30 * time.Minute})
	if err != nil {
		t.Fatalf("Seal env1: %v", err)
	}
	env2, err := Seal(alice, bob.Public, inv, SealOptions{Now: now, TTL: 30 * time.Minute})
	if err != nil {
		t.Fatalf("Seal env2: %v", err)
	}

	// Fresh ephemeral keys, salts, nonces, and ciphertexts per envelope.
	if env1.EnvelopeID == env2.EnvelopeID {
		t.Fatalf("expected distinct envelope IDs")
	}
	if env1.EphemeralX25519Pub == env2.EphemeralX25519Pub {
		t.Fatalf("expected fresh ephemeral X25519 keys")
	}
	if env1.HKDFSalt == env2.HKDFSalt {
		t.Fatalf("expected fresh HKDF salts")
	}
	if env1.Nonce == env2.Nonce {
		t.Fatalf("expected fresh AES-GCM nonces")
	}
	if env1.Ciphertext == env2.Ciphertext {
		t.Fatalf("expected distinct ciphertexts")
	}

	opened, err := Open(env1, bob, alice.Public, OpenOptions{Now: now.Add(5 * time.Minute)})
	if err != nil {
		t.Fatalf("Open env1: %v", err)
	}
	if opened.EnvelopeID != env1.EnvelopeID || opened.SenderID != "alice" || opened.RecipientID != "bob" {
		t.Fatalf("unexpected metadata: %+v", opened)
	}
	if opened.Invitation.WorkRef != inv.WorkRef || opened.Invitation.Summary != inv.Summary {
		t.Fatalf("unexpected invitation: %+v", opened.Invitation)
	}
}

func TestWrongRecipientRejected(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	mallory, _ := GenerateIdentity("mallory")

	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	env, err := Seal(alice, bob.Public, sampleInvitation("inv-wrong-rcpt"), SealOptions{
		Now: now,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Mallory cannot open an envelope addressed to Bob.
	if _, err := Open(env, mallory, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("wrong recipient err = %v, want ErrWrongRecipient", err)
	}

	// Even if Mallory rewrites RecipientID/Fingerprint to herself, signature check fails.
	forged := *env
	forged.RecipientID = mallory.ID
	forged.RecipientFingerprint = mallory.Public.Fingerprint
	if _, err := Open(&forged, mallory, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("rewritten recipient err = %v, want ErrInvalidSignature", err)
	}

	// Defense-in-depth: even if a misbehaving sender signed an envelope with Mallory's
	// metadata while encrypting to Bob's X25519 key, AEAD decryption must fail.
	resigned := forged
	parsed, err := parseEnvelope(&resigned)
	if err != nil {
		t.Fatalf("parseEnvelope: %v", err)
	}
	aliceEdPriv, _ := alice.Ed25519PrivateKey()
	sigInput := buildSignatureInput(parsed.aad, parsed.nonce, parsed.ciphertext)
	resigned.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(aliceEdPriv, sigInput))
	if _, err := Open(&resigned, mallory, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong X25519 key with valid signature err = %v, want ErrDecryptionFailed", err)
	}
}

func TestSenderPinningAndMismatch(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	imposterAlice, _ := GenerateIdentity("alice")
	carol, _ := GenerateIdentity("carol")
	bob, _ := GenerateIdentity("bob")

	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	env, err := Seal(alice, bob.Public, sampleInvitation("inv-sender-pin"), SealOptions{
		Now: now,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := Open(env, bob, carol.Public, OpenOptions{Now: now}); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("wrong sender ID err = %v, want ErrSenderMismatch", err)
	}
	if _, err := Open(env, bob, imposterAlice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("imposter same-ID key err = %v, want ErrSenderMismatch", err)
	}
}

func TestTamperRejection(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")

	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	orig, err := Seal(alice, bob.Public, sampleInvitation("inv-tamper"), SealOptions{
		Now: now,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	flipB64 := func(s string) string {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decode b64: %v", err)
		}
		raw[0] ^= 0x01
		return base64.StdEncoding.EncodeToString(raw)
	}

	otherEphem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other ephem: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(e *Envelope)
		wantErr error
	}{
		{
			name:    "ciphertext bit flip",
			mutate:  func(e *Envelope) { e.Ciphertext = flipB64(e.Ciphertext) },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "nonce bit flip",
			mutate:  func(e *Envelope) { e.Nonce = flipB64(e.Nonce) },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "signature bit flip",
			mutate:  func(e *Envelope) { e.Signature = flipB64(e.Signature) },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "hkdf salt bit flip",
			mutate:  func(e *Envelope) { e.HKDFSalt = flipB64(e.HKDFSalt) },
			wantErr: ErrInvalidSignature,
		},
		{
			name: "ephemeral x25519 pub replaced",
			mutate: func(e *Envelope) {
				e.EphemeralX25519Pub = base64.StdEncoding.EncodeToString(otherEphem.PublicKey().Bytes())
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "expires_at extended",
			mutate:  func(e *Envelope) { e.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339Nano) },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "created_at backdated",
			mutate:  func(e *Envelope) { e.CreatedAt = now.Add(-5 * time.Minute).Format(time.RFC3339Nano) },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "envelope_id modified",
			mutate:  func(e *Envelope) { e.EnvelopeID = "env-tampered-id" },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "recipient_id modified",
			mutate:  func(e *Envelope) { e.RecipientID = "eve" },
			wantErr: ErrInvalidSignature,
		},
		{
			name:    "sender_id modified",
			mutate:  func(e *Envelope) { e.SenderID = "eve" },
			wantErr: ErrSenderMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mut := *orig
			tc.mutate(&mut)
			_, err := Open(&mut, bob, alice.Public, OpenOptions{Now: now})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Open(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// Defense-in-depth AEAD check: tampering ciphertext and re-signing with Alice's key
	// must STILL fail AES-256-GCM authentication.
	t.Run("aead rejects tampered ciphertext even if re-signed", func(t *testing.T) {
		mut := *orig
		mut.Ciphertext = flipB64(mut.Ciphertext)
		parsed, err := parseEnvelope(&mut)
		if err != nil {
			t.Fatalf("parseEnvelope: %v", err)
		}
		aliceEdPriv, _ := alice.Ed25519PrivateKey()
		sigInput := buildSignatureInput(parsed.aad, parsed.nonce, parsed.ciphertext)
		mut.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(aliceEdPriv, sigInput))
		if _, err := Open(&mut, bob, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("re-signed tampered ciphertext err = %v, want ErrDecryptionFailed", err)
		}
	})
}

func TestExpiryEnforcement(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	base := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)

	// Non-positive TTL or past ExpiresAt rejected on Seal.
	if _, err := Seal(alice, bob.Public, sampleInvitation("inv-bad-ttl"), SealOptions{Now: base, TTL: 0}); !errors.Is(err, ErrExpired) {
		t.Fatalf("zero TTL err = %v, want ErrExpired", err)
	}
	if _, err := Seal(alice, bob.Public, sampleInvitation("inv-past-exp"), SealOptions{Now: base, ExpiresAt: base.Add(-time.Second)}); !errors.Is(err, ErrExpired) {
		t.Fatalf("past ExpiresAt err = %v, want ErrExpired", err)
	}

	env, err := Seal(alice, bob.Public, sampleInvitation("inv-exp-1"), SealOptions{
		Now: base,
		TTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Future created_at beyond skew rejected.
	if _, err := Open(env, bob, alice.Public, OpenOptions{Now: base.Add(-10 * time.Minute)}); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("before created_at skew err = %v, want ErrNotYetValid", err)
	}

	// Just before expiry succeeds.
	if _, err := Open(env, bob, alice.Public, OpenOptions{Now: base.Add(9*time.Minute + 59*time.Second)}); err != nil {
		t.Fatalf("open before expiry: %v", err)
	}

	// Exactly at expiry and after expiry rejected.
	if _, err := Open(env, bob, alice.Public, OpenOptions{Now: base.Add(10 * time.Minute)}); !errors.Is(err, ErrExpired) {
		t.Fatalf("at expiry err = %v, want ErrExpired", err)
	}
	if _, err := Open(env, bob, alice.Public, OpenOptions{Now: base.Add(11 * time.Minute)}); !errors.Is(err, ErrExpired) {
		t.Fatalf("after expiry err = %v, want ErrExpired", err)
	}

	// Mailbox refuses deposit of already-expired envelope.
	mb, err := OpenMailboxWithClock(filepath.Join(t.TempDir(), "mb"), func() time.Time {
		return base.Add(11 * time.Minute)
	})
	if err != nil {
		t.Fatalf("OpenMailboxWithClock: %v", err)
	}
	if _, err := mb.Deposit(env); !errors.Is(err, ErrExpired) {
		t.Fatalf("Deposit expired err = %v, want ErrExpired", err)
	}
}

func TestMailboxAtomicNoOverwriteAndConcurrency(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	base := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)

	mb, err := OpenMailboxWithClock(filepath.Join(t.TempDir(), "mb"), func() time.Time { return base })
	if err != nil {
		t.Fatalf("OpenMailboxWithClock: %v", err)
	}

	env1, err := Seal(alice, bob.Public, sampleInvitation("inv-orig"), SealOptions{
		EnvelopeID: "env-fixed-001",
		Now:        base,
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal env1: %v", err)
	}
	env2, err := Seal(alice, bob.Public, sampleInvitation("inv-overwrite-attempt"), SealOptions{
		EnvelopeID: "env-fixed-001",
		Now:        base,
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("Seal env2: %v", err)
	}

	path1, err := mb.Deposit(env1)
	if err != nil {
		t.Fatalf("Deposit env1: %v", err)
	}
	origBytes, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("ReadFile path1: %v", err)
	}

	// Second deposit with same envelope ID must fail and leave original file intact.
	if _, err := mb.Deposit(env2); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("overwrite deposit err = %v, want ErrAlreadyExists", err)
	}
	afterBytes, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("existing envelope file was mutated on rejected duplicate deposit")
	}

	// Concurrent deposit race: strictly 1 succeeds, rest get ErrAlreadyExists.
	const workers = 16
	var succeeded atomic.Int32
	var alreadyExists atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env, err := Seal(alice, bob.Public, sampleInvitation("inv-race"), SealOptions{
				EnvelopeID: "env-race-deposit",
				Now:        base,
				TTL:        time.Hour,
			})
			if err != nil {
				t.Errorf("Seal race: %v", err)
				return
			}
			<-start
			_, err = mb.Deposit(env)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, ErrAlreadyExists):
				alreadyExists.Add(1)
			default:
				t.Errorf("unexpected race deposit err: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || alreadyExists.Load() != workers-1 {
		t.Fatalf("concurrent deposit: succeeded=%d alreadyExists=%d, want 1 and %d",
			succeeded.Load(), alreadyExists.Load(), workers-1)
	}
}

func TestMailboxReplaySuppressionAfterReopen(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	mallory, _ := GenerateIdentity("mallory")
	base := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)

	mbDir := filepath.Join(t.TempDir(), "mb")
	mb, err := OpenMailboxWithClock(mbDir, func() time.Time { return base })
	if err != nil {
		t.Fatalf("OpenMailboxWithClock: %v", err)
	}

	inv := sampleInvitation("inv-replay-secret-marker")
	env, envPath, err := mb.DepositInvitation(alice, bob.Public, inv, SealOptions{
		Now: base,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("DepositInvitation: %v", err)
	}
	rawEnvelopeCopy, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("ReadFile envelope: %v", err)
	}

	// Wrong recipient attempt must NOT poison replay ledger.
	if _, err := mb.Open(env.EnvelopeID, mallory, alice.Public, OpenOptions{Now: base}); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("mallory open err = %v, want ErrWrongRecipient", err)
	}
	replayed, err := mb.IsReplayed(env.EnvelopeID)
	if err != nil || replayed {
		t.Fatalf("wrong recipient poisoned replay state: replayed=%v err=%v", replayed, err)
	}

	// Legitimate recipient opens once -> succeeds.
	opened, err := mb.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: base})
	if err != nil {
		t.Fatalf("legitimate Open: %v", err)
	}
	if opened.Invitation.InvitationID != inv.InvitationID {
		t.Fatalf("unexpected invitation id: %s", opened.Invitation.InvitationID)
	}

	// Immediate replay fails.
	if _, err := mb.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: base}); !errors.Is(err, ErrReplay) {
		t.Fatalf("immediate replay err = %v, want ErrReplay", err)
	}

	// Reopen mailbox from disk (fresh Mailbox instance) -> replay suppression MUST persist.
	reopened, err := OpenMailboxWithClock(mbDir, func() time.Time { return base.Add(time.Minute) })
	if err != nil {
		t.Fatalf("reopen mailbox: %v", err)
	}
	if _, err := reopened.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: base.Add(time.Minute)}); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after reopen err = %v, want ErrReplay", err)
	}

	// Even if envelope is removed from inbox and re-deposited (or manually copied back),
	// replay suppression MUST still reject it.
	if err := os.Remove(envPath); err != nil {
		t.Fatalf("remove inbox file: %v", err)
	}
	if _, err := reopened.Deposit(env); !errors.Is(err, ErrReplay) {
		t.Fatalf("re-deposit after open err = %v, want ErrReplay", err)
	}
	if err := os.WriteFile(envPath, rawEnvelopeCopy, 0o600); err != nil {
		t.Fatalf("manually copy envelope back: %v", err)
	}
	if _, err := reopened.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: base.Add(2 * time.Minute)}); !errors.Is(err, ErrReplay) {
		t.Fatalf("open manually restored replay err = %v, want ErrReplay", err)
	}

	// Verify replay directory stores zero plaintext invitation content.
	replayEntries, err := os.ReadDir(filepath.Join(mbDir, replayDirName))
	if err != nil {
		t.Fatalf("ReadDir replay: %v", err)
	}
	if len(replayEntries) < 2 {
		t.Fatalf("expected id and sha replay markers, got %d", len(replayEntries))
	}
	for _, entry := range replayEntries {
		content, err := os.ReadFile(filepath.Join(mbDir, replayDirName, entry.Name()))
		if err != nil {
			t.Fatalf("read replay file: %v", err)
		}
		text := string(content)
		if strings.Contains(text, inv.Summary) || strings.Contains(text, inv.WorkRef) || strings.Contains(text, inv.InvitationID) {
			t.Fatalf("replay file %s leaked plaintext invitation data", entry.Name())
		}
	}

	// Concurrent Open race on a fresh envelope: strictly 1 succeeds, rest get ErrReplay.
	envRace, _, err := reopened.DepositInvitation(alice, bob.Public, sampleInvitation("inv-open-race"), SealOptions{
		Now: base,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("DepositInvitation race: %v", err)
	}
	const readers = 16
	var openOK atomic.Int32
	var openReplay atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := reopened.Open(envRace.EnvelopeID, bob, alice.Public, OpenOptions{Now: base})
			switch {
			case err == nil:
				openOK.Add(1)
			case errors.Is(err, ErrReplay):
				openReplay.Add(1)
			default:
				t.Errorf("unexpected race open err: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if openOK.Load() != 1 || openReplay.Load() != readers-1 {
		t.Fatalf("concurrent open: ok=%d replay=%d, want 1 and %d", openOK.Load(), openReplay.Load(), readers-1)
	}
}

func TestNoTranscriptCaptureEnforcement(t *testing.T) {
	// Unknown transcript JSON field rejected.
	smuggled := []byte(`{
		"schema": "posta/invitation/v1",
		"invitation_id": "inv-1",
		"work_ref": "nexum:task/1",
		"action": "review",
		"summary": "Review patch",
		"transcript": "user: hello\nagent: world"
	}`)
	if _, err := UnmarshalInvitation(smuggled); !errors.Is(err, ErrTranscriptDisallowed) {
		t.Fatalf("smuggled transcript field err = %v, want ErrTranscriptDisallowed", err)
	}

	// Arbitrary unknown JSON field rejected.
	unknown := []byte(`{
		"schema": "posta/invitation/v1",
		"invitation_id": "inv-1",
		"work_ref": "nexum:task/1",
		"action": "review",
		"summary": "Review patch",
		"extra_blob": "nope"
	}`)
	if _, err := UnmarshalInvitation(unknown); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("unknown field err = %v, want ErrInvalidInvitation", err)
	}

	// Transcript-like constraint keys rejected.
	for _, key := range []string{"transcript", "chat_history", "speech_log", "conversation_id", "messages"} {
		inv := sampleInvitation("inv-c")
		inv.Constraints = map[string]string{key: "value"}
		if err := inv.Validate(); !errors.Is(err, ErrTranscriptDisallowed) {
			t.Fatalf("constraint key %q err = %v, want ErrTranscriptDisallowed", key, err)
		}
	}

	// Multi-line summary rejected to prevent transcript stuffing.
	multi := sampleInvitation("inv-multi")
	multi.Summary = "User: please do X\nAssistant: sure thing"
	if err := multi.Validate(); !errors.Is(err, ErrTranscriptDisallowed) {
		t.Fatalf("multiline summary err = %v, want ErrTranscriptDisallowed", err)
	}

	// Oversized summary rejected.
	longSummary := sampleInvitation("inv-long")
	longSummary.Summary = strings.Repeat("a", MaxSummaryRunes+1)
	if err := longSummary.Validate(); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("oversized summary err = %v, want ErrInvalidInvitation", err)
	}

	// Disallowed action rejected.
	badAction := sampleInvitation("inv-act")
	badAction.Action = "exec_shell"
	if err := badAction.Validate(); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("bad action err = %v, want ErrInvalidInvitation", err)
	}

	// Malformed artifact digest rejected.
	badDigest := sampleInvitation("inv-dig")
	badDigest.ArtifactDigests = map[string]string{"spec": "md5:1234"}
	if err := badDigest.Validate(); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("bad digest err = %v, want ErrInvalidInvitation", err)
	}

	// Even if a malicious sender bypasses MarshalInvitation and encrypts a smuggled
	// transcript JSON payload directly with valid crypto, Open rejects it!
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	smuggledEnv := sealRawPayloadForTest(t, alice, bob.Public, smuggled, now, time.Hour)
	if _, err := Open(smuggledEnv, bob, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrTranscriptDisallowed) {
		t.Fatalf("Open smuggled transcript payload err = %v, want ErrTranscriptDisallowed", err)
	}
}

func TestFilenameSwapAttackRejected(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	base := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)

	mbDir := filepath.Join(t.TempDir(), "mb")
	mb, err := OpenMailboxWithClock(mbDir, func() time.Time { return base })
	if err != nil {
		t.Fatalf("OpenMailboxWithClock: %v", err)
	}
	env, envPath, err := mb.DepositInvitation(alice, bob.Public, sampleInvitation("inv-swap"), SealOptions{
		Now: base,
		TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("DepositInvitation: %v", err)
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	renamedPath := filepath.Join(mbDir, inboxDirName, "env-swapped-name"+envelopeFileSuffix)
	if err := os.WriteFile(renamedPath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile swapped: %v", err)
	}

	if _, err := mb.Open("env-swapped-name", bob, alice.Public, OpenOptions{Now: base}); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("filename swap err = %v, want ErrInvalidEnvelope (orig=%s)", err, env.EnvelopeID)
	}
}

func sealRawPayloadForTest(t *testing.T, sender *PrivateIdentity, recipient PublicIdentity, rawPayload []byte, now time.Time, ttl time.Duration) *Envelope {
	t.Helper()
	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ephem key: %v", err)
	}
	rcptXPub, err := recipient.X25519PublicKey()
	if err != nil {
		t.Fatalf("rcpt xpub: %v", err)
	}
	shared, err := ephemPriv.ECDH(rcptXPub)
	if err != nil {
		t.Fatalf("ecdh: %v", err)
	}
	salt := make([]byte, hkdfSaltSize)
	nonce := make([]byte, gcmNonceSize)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)

	expiresAt := now.Add(ttl)
	env := &Envelope{
		Version:              EnvelopeVersion,
		CipherSuite:          CipherSuite,
		EnvelopeID:           "env-smuggled-test",
		SenderID:             sender.ID,
		SenderFingerprint:    sender.Public.Fingerprint,
		RecipientID:          recipient.ID,
		RecipientFingerprint: recipient.Fingerprint,
		EphemeralX25519Pub:   base64.StdEncoding.EncodeToString(ephemPriv.PublicKey().Bytes()),
		HKDFSalt:             base64.StdEncoding.EncodeToString(salt),
		Nonce:                base64.StdEncoding.EncodeToString(nonce),
		CreatedAt:            now.Format(time.RFC3339Nano),
		ExpiresAt:            expiresAt.Format(time.RFC3339Nano),
		ContentType:          InvitationSchema,
	}
	aad := buildEnvelopeAAD(env, ephemPriv.PublicKey().Bytes(), salt, now, expiresAt)
	key, err := deriveEnvelopeKey(shared, salt, aad)
	if err != nil {
		t.Fatalf("deriveEnvelopeKey: %v", err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	ct := gcm.Seal(nil, nonce, rawPayload, aad)
	env.Ciphertext = base64.StdEncoding.EncodeToString(ct)

	edPriv, _ := sender.Ed25519PrivateKey()
	sig := ed25519.Sign(edPriv, buildSignatureInput(aad, nonce, ct))
	env.Signature = base64.StdEncoding.EncodeToString(sig)
	return env
}
