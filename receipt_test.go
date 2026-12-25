package posta

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	goldenEnvelopeDigest     = "sha256:6fd39b0770641ad92847f6ae1e3581195f0d92bb5c6602624ca5f038f812319a"
	goldenEnvelopeFileSHA256 = "sha256:f5f44627287019fdd4a4276e221b0b9c16d72a57037e274019c583c7844fdf13"
	goldenEnvelopeFileHex    = "f5f44627287019fdd4a4276e221b0b9c16d72a57037e274019c583c7844fdf13"
	goldenEnvelopeFileSize   = 1291

	goldenEnvelopeJSON = `{
  "version": "posta/envelope/v1",
  "cipher_suite": "X25519-HKDF-SHA256-AES256GCM-Ed25519",
  "envelope_id": "env-golden-0001",
  "sender_id": "alice-golden",
  "sender_fingerprint": "sha256:55d5b42d1705c94aac2e52b066a5e0abbdc5dd228d987ddd3e4b51d26ea0251b",
  "recipient_id": "bob-golden",
  "recipient_fingerprint": "sha256:2f8c09273d5eb9607eab5432aa72c4f628db91e90ba305c0479967d25499c457",
  "ephemeral_x25519_pub": "OS0XSjizsb6vrx/oJIcIQcX6UxvG6v22QCwSRmRIjBw=",
  "hkdf_salt": "cHFyc3R1dnd4eXp7fH1+f4CBgoOEhYaHiImKi4yNjo8=",
  "nonce": "kJGSk5SVlpeYmZqb",
  "created_at": "2026-12-25T18:00:00Z",
  "expires_at": "2026-12-25T19:00:00Z",
  "content_type": "posta/invitation/v1",
  "ciphertext": "lkPkTRu6LVPW2xdWGmsthK3bmJXYWkz4Pz/BiWokPsyIzHKVS9nQM0MGXZL5xuxz5ompm929meF7MckNLGNUFER8cctqHcSS6qdZaBBtHWDebZsod2pXs9YyLyqa2ZBvjL/LQgWBHNpmpeaXn1kF37ZpbJ+yrP5htHW3KRADGpIYUr7j42qcskdL7gMgH8rtZ9VGwi+PEst/M8OoN5EtWLC7swaZKn461E+Jh5LGZUBWR/OgnwJMve1u987vaEnmty4nEa9Y0u9X25wvpsL2YWbgdo/aSeXJZ696200XgX3DASVuFAJ+MquHZYZpsoYB8YDNafOxt8N7g/RRFcVu0DTyXeU9jrxY6zTbMqMHQEsnvhtVttqSlqcuAGhp0l0ZZRHVGVgtAd3NGUHCRM4huA4EOFhgFn5GFp5f+8dhVydzqE9RDLVjp1/eCmMNaCZ7hfkr4aqgA9LFudNU0WD5kWNj7bLJAfyU",
  "signature": "84Q9eFw2QgB2Bf8nHKPPfnKMjqyCIGzYGob7OTbLyz5w3JE+X+pX8W0gVLPlAkcb73icAoZw6lrDlEDgUS+eCw=="
}
`

	goldenTransferDescriptorJSON = `{
  "schema": "posta/transfer-descriptor/v1",
  "envelope_id": "env-golden-0001",
  "sender_id": "alice-golden",
  "sender_fingerprint": "sha256:55d5b42d1705c94aac2e52b066a5e0abbdc5dd228d987ddd3e4b51d26ea0251b",
  "recipient_id": "bob-golden",
  "recipient_fingerprint": "sha256:2f8c09273d5eb9607eab5432aa72c4f628db91e90ba305c0479967d25499c457",
  "envelope_digest": "sha256:6fd39b0770641ad92847f6ae1e3581195f0d92bb5c6602624ca5f038f812319a",
  "file_sha256": "sha256:f5f44627287019fdd4a4276e221b0b9c16d72a57037e274019c583c7844fdf13",
  "file_size": 1291,
  "issued_at": "2026-12-25T18:00:00Z",
  "expires_at": "2026-12-25T19:00:00Z",
  "signature": "o9h1mAr1xnfNXc46d3xOBOyryEQ9244pR7KKuTBMll4ZGrLz5j+26wznnFovbfguAXvqJPguJq0XYpDvWcUEAw=="
}
`

	goldenDropHostReceiptJSON = `{
  "schema": "posta/deposit-receipt/v1",
  "envelope_id": "env-golden-0001",
  "envelope_digest": "sha256:6fd39b0770641ad92847f6ae1e3581195f0d92bb5c6602624ca5f038f812319a",
  "sender_id": "alice-golden",
  "sender_fingerprint": "sha256:55d5b42d1705c94aac2e52b066a5e0abbdc5dd228d987ddd3e4b51d26ea0251b",
  "recipient_id": "bob-golden",
  "recipient_fingerprint": "sha256:2f8c09273d5eb9607eab5432aa72c4f628db91e90ba305c0479967d25499c457",
  "signer_id": "drophost-golden",
  "signer_fingerprint": "sha256:02ed3d5ec8d53a810289955d8ad5553e5e7c9ef7d6ed53fa44896262f3d67f89",
  "stage": "staged_drop_host",
  "timestamp": "2026-12-25T18:01:00Z",
  "signature": "kCp9ce/vnKkImo4aDlU3l6kWFf16/tFgCMqnW0Mvy8sf2dTJNtmdInCTE5f6tlNuTEHwHWMirY7jg8juN5HXBQ=="
}
`

	goldenRecipientReceiptJSON = `{
  "schema": "posta/deposit-receipt/v1",
  "envelope_id": "env-golden-0001",
  "envelope_digest": "sha256:6fd39b0770641ad92847f6ae1e3581195f0d92bb5c6602624ca5f038f812319a",
  "sender_id": "alice-golden",
  "sender_fingerprint": "sha256:55d5b42d1705c94aac2e52b066a5e0abbdc5dd228d987ddd3e4b51d26ea0251b",
  "recipient_id": "bob-golden",
  "recipient_fingerprint": "sha256:2f8c09273d5eb9607eab5432aa72c4f628db91e90ba305c0479967d25499c457",
  "signer_id": "bob-golden",
  "signer_fingerprint": "sha256:2f8c09273d5eb9607eab5432aa72c4f628db91e90ba305c0479967d25499c457",
  "stage": "deposited_recipient",
  "timestamp": "2026-12-25T18:02:00Z",
  "signature": "9/eo5KxqKWE8k7CVbJUiBbZM5aRxcy0OZWGdFhPF3QgPNJLu5r4qXQCYEUPzhqHIQl6qzbCcHY5szr7qTAxSBw=="
}
`
)

func deterministicIdentity(id string, seedByte, xByte byte) *PrivateIdentity {
	var edSeed [ed25519.SeedSize]byte
	var xScalar [32]byte
	for i := range edSeed {
		edSeed[i] = seedByte + byte(i)
	}
	for i := range xScalar {
		xScalar[i] = xByte + byte(i)
	}
	xScalar[0] &= 248
	xScalar[31] &= 127
	xScalar[31] |= 64

	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	edPub := edPriv.Public().(ed25519.PublicKey)
	xPriv, err := ecdh.X25519().NewPrivateKey(xScalar[:])
	if err != nil {
		panic(err)
	}
	xPubBytes := xPriv.PublicKey().Bytes()

	return &PrivateIdentity{
		Schema:        IdentitySchema,
		ID:            id,
		Ed25519Seed:   base64.StdEncoding.EncodeToString(edSeed[:]),
		X25519Private: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		Public: PublicIdentity{
			Schema:        IdentitySchema,
			ID:            id,
			Ed25519Public: base64.StdEncoding.EncodeToString(edPub),
			X25519Public:  base64.StdEncoding.EncodeToString(xPubBytes),
			Fingerprint:   computeIdentityFingerprint(id, edPub, xPubBytes),
		},
	}
}

func deterministicGoldenEnvelope(sender *PrivateIdentity, recipient PublicIdentity, now time.Time) *Envelope {
	inv, err := ContactProfile{
		Contact:    recipient.ID,
		Purpose:    "Confirm offline pilot contact path",
		ReplyScope: "conversation_only",
		Revision:   1,
	}.ToInvitation(InvitationMeta{
		InvitationID: "inv-golden-0001",
		WorkRef:      "posta:contact/bob-golden",
		Summary:      "Golden fixture invitation for contract verification",
	})
	if err != nil {
		panic(err)
	}
	plaintext, err := MarshalInvitation(inv)
	if err != nil {
		panic(err)
	}
	var ephemRaw [32]byte
	var salt [hkdfSaltSize]byte
	var nonce [gcmNonceSize]byte
	for i := range ephemRaw {
		ephemRaw[i] = 0x50 + byte(i)
	}
	ephemRaw[0] &= 248
	ephemRaw[31] &= 127
	ephemRaw[31] |= 64
	for i := range salt {
		salt[i] = 0x70 + byte(i)
	}
	for i := range nonce {
		nonce[i] = 0x90 + byte(i)
	}

	ephemPriv, err := ecdh.X25519().NewPrivateKey(ephemRaw[:])
	if err != nil {
		panic(err)
	}
	rcptXPub, err := recipient.X25519PublicKey()
	if err != nil {
		panic(err)
	}
	shared, err := ephemPriv.ECDH(rcptXPub)
	if err != nil {
		panic(err)
	}

	expiresAt := now.UTC().Add(time.Hour)
	env := &Envelope{
		Version:              EnvelopeVersion,
		CipherSuite:          CipherSuite,
		EnvelopeID:           "env-golden-0001",
		SenderID:             sender.ID,
		SenderFingerprint:    sender.Public.Fingerprint,
		RecipientID:          recipient.ID,
		RecipientFingerprint: recipient.Fingerprint,
		EphemeralX25519Pub:   base64.StdEncoding.EncodeToString(ephemPriv.PublicKey().Bytes()),
		HKDFSalt:             base64.StdEncoding.EncodeToString(salt[:]),
		Nonce:                base64.StdEncoding.EncodeToString(nonce[:]),
		CreatedAt:            now.UTC().Format(time.RFC3339Nano),
		ExpiresAt:            expiresAt.Format(time.RFC3339Nano),
		ContentType:          InvitationSchema,
	}
	aad := buildEnvelopeAAD(env, ephemPriv.PublicKey().Bytes(), salt[:], now.UTC(), expiresAt)
	key, err := deriveEnvelopeKey(shared, salt[:], aad)
	if err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	ct := gcm.Seal(nil, nonce[:], plaintext, aad)
	env.Ciphertext = base64.StdEncoding.EncodeToString(ct)

	edPriv, err := sender.Ed25519PrivateKey()
	if err != nil {
		panic(err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, buildSignatureInput(aad, nonce[:], ct)))
	return env
}

func TestGoldenFixturesExactBytesAndDigests(t *testing.T) {
	alice := deterministicIdentity("alice-golden", 0x11, 0x21)
	bob := deterministicIdentity("bob-golden", 0x31, 0x41)
	dropHost := deterministicIdentity("drophost-golden", 0x51, 0x61)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)

	// 1. Envelope deterministic serialization, canonical digest vs exact file SHA-256.
	envFromCode := deterministicGoldenEnvelope(alice, bob.Public, now)
	envBytesFromCode, err := MarshalEnvelope(envFromCode)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	if string(envBytesFromCode) != goldenEnvelopeJSON {
		t.Fatalf("envelope JSON mismatch:\ngot:\n%s\nwant:\n%s", envBytesFromCode, goldenEnvelopeJSON)
	}

	env, err := UnmarshalEnvelopeBounded([]byte(goldenEnvelopeJSON), MaxEnvelopeBytes)
	if err != nil {
		t.Fatalf("UnmarshalEnvelopeBounded golden: %v", err)
	}
	envDigest, err := env.Digest()
	if err != nil {
		t.Fatalf("env.Digest: %v", err)
	}
	if envDigest != goldenEnvelopeDigest {
		t.Fatalf("Envelope.Digest = %s, want %s", envDigest, goldenEnvelopeDigest)
	}
	fileSHA := BytesSHA256([]byte(goldenEnvelopeJSON))
	if fileSHA != goldenEnvelopeFileSHA256 {
		t.Fatalf("BytesSHA256 = %s, want %s", fileSHA, goldenEnvelopeFileSHA256)
	}
	if envDigest == fileSHA {
		t.Fatalf("canonical envelope digest must differ from serialized file sha256")
	}
	if len(goldenEnvelopeJSON) != goldenEnvelopeFileSize {
		t.Fatalf("golden envelope size = %d, want %d", len(goldenEnvelopeJSON), goldenEnvelopeFileSize)
	}

	// Verify and Open both succeed against golden envelope.
	if err := Verify(env, bob.Public, alice.Public, OpenOptions{Now: now.Add(time.Minute)}); err != nil {
		t.Fatalf("Verify golden envelope: %v", err)
	}
	opened, err := Open(env, bob, alice.Public, OpenOptions{Now: now.Add(time.Minute)})
	if err != nil {
		t.Fatalf("Open golden envelope: %v", err)
	}
	dp, err := DecodeProfile(opened.Invitation)
	if err != nil || dp.Profile != ProfileContact || dp.Contact.Contact != "bob-golden" {
		t.Fatalf("DecodeProfile golden envelope: err=%v dp=%+v", err, dp)
	}

	// 2. Golden TransferDescriptor exact round-trip and verification.
	descFromCode, err := NewTransferDescriptor(alice, env, []byte(goldenEnvelopeJSON), TransferDescriptorOptions{Now: now})
	if err != nil {
		t.Fatalf("NewTransferDescriptor: %v", err)
	}
	descBytesFromCode, err := MarshalTransferDescriptor(descFromCode)
	if err != nil {
		t.Fatalf("MarshalTransferDescriptor: %v", err)
	}
	if string(descBytesFromCode) != goldenTransferDescriptorJSON {
		t.Fatalf("transfer descriptor JSON mismatch:\ngot:\n%s\nwant:\n%s", descBytesFromCode, goldenTransferDescriptorJSON)
	}
	desc, err := UnmarshalTransferDescriptor([]byte(goldenTransferDescriptorJSON))
	if err != nil {
		t.Fatalf("UnmarshalTransferDescriptor golden: %v", err)
	}
	if hexDigest, err := desc.FileSHA256Hex(); err != nil || hexDigest != goldenEnvelopeFileHex {
		t.Fatalf("FileSHA256Hex = %q err=%v, want %q", hexDigest, err, goldenEnvelopeFileHex)
	}
	if err := VerifyTransferDescriptor(desc, bob.Public, alice.Public, TransferVerifyOptions{
		Now:      now.Add(5 * time.Minute),
		MaxBytes: MaxEnvelopeBytes,
	}); err != nil {
		t.Fatalf("VerifyTransferDescriptor golden: %v", err)
	}
	if err := VerifyTransferDescriptorBytes(desc, []byte(goldenEnvelopeJSON), MaxEnvelopeBytes); err != nil {
		t.Fatalf("VerifyTransferDescriptorBytes golden: %v", err)
	}

	// 3. Golden DepositReceipt fixtures for both staged_drop_host and deposited_recipient.
	dropFromCode, err := NewDepositReceipt(dropHost, env, DepositStageStagedDropHost, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("NewDepositReceipt dropHost: %v", err)
	}
	dropBytesFromCode, err := MarshalDepositReceipt(dropFromCode)
	if err != nil {
		t.Fatalf("MarshalDepositReceipt dropHost: %v", err)
	}
	if string(dropBytesFromCode) != goldenDropHostReceiptJSON {
		t.Fatalf("drop-host receipt JSON mismatch:\ngot:\n%s\nwant:\n%s", dropBytesFromCode, goldenDropHostReceiptJSON)
	}
	dropRcpt, err := UnmarshalDepositReceipt([]byte(goldenDropHostReceiptJSON))
	if err != nil {
		t.Fatalf("UnmarshalDepositReceipt dropHost: %v", err)
	}
	if err := VerifyDepositReceipt(dropRcpt, dropHost.Public, alice.Public, bob.Public, OpenOptions{Now: now.Add(2 * time.Minute)}); err != nil {
		t.Fatalf("VerifyDepositReceipt dropHost: %v", err)
	}
	if err := dropRcpt.MatchesEnvelope(env); err != nil {
		t.Fatalf("dropRcpt.MatchesEnvelope: %v", err)
	}

	bobFromCode, err := NewDepositReceipt(bob, env, DepositStageDepositedRecipient, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("NewDepositReceipt bob: %v", err)
	}
	bobBytesFromCode, err := MarshalDepositReceipt(bobFromCode)
	if err != nil {
		t.Fatalf("MarshalDepositReceipt bob: %v", err)
	}
	if string(bobBytesFromCode) != goldenRecipientReceiptJSON {
		t.Fatalf("recipient receipt JSON mismatch:\ngot:\n%s\nwant:\n%s", bobBytesFromCode, goldenRecipientReceiptJSON)
	}
	bobRcpt, err := UnmarshalDepositReceipt([]byte(goldenRecipientReceiptJSON))
	if err != nil {
		t.Fatalf("UnmarshalDepositReceipt bob: %v", err)
	}
	if err := VerifyDepositReceipt(bobRcpt, bob.Public, alice.Public, bob.Public, OpenOptions{Now: now.Add(3 * time.Minute)}); err != nil {
		t.Fatalf("VerifyDepositReceipt bob: %v", err)
	}
	if err := bobRcpt.MatchesEnvelope(env); err != nil {
		t.Fatalf("bobRcpt.MatchesEnvelope: %v", err)
	}
}

func TestVerifyWithoutDecryptionOrReplayMutation(t *testing.T) {
	alice := deterministicIdentity("alice-verify", 0x12, 0x22)
	bob := deterministicIdentity("bob-verify", 0x32, 0x42)
	carol := deterministicIdentity("carol-verify", 0x52, 0x62)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)

	mbDir := filepath.Join(t.TempDir(), "mb")
	mb, err := OpenMailboxWithClock(mbDir, func() time.Time { return now })
	if err != nil {
		t.Fatalf("OpenMailboxWithClock: %v", err)
	}
	inv := Invitation{
		Schema:       InvitationSchema,
		InvitationID: "inv-verify-1",
		WorkRef:      "nexum:task/verify-helper",
		Action:       "review",
		Summary:      "Verify without decrypting or mutating replay state",
	}
	env, _, err := mb.DepositInvitation(alice, bob.Public, inv, SealOptions{Now: now, TTL: 10 * time.Minute})
	if err != nil {
		t.Fatalf("DepositInvitation: %v", err)
	}

	// Verify repeatedly using only bob.Public (never bob's private identity).
	for i := 0; i < 3; i++ {
		if err := Verify(env, bob.Public, alice.Public, OpenOptions{Now: now.Add(time.Minute)}); err != nil {
			t.Fatalf("Verify attempt %d: %v", i, err)
		}
	}

	// Replay ledger MUST remain untouched.
	replayed, err := mb.IsReplayed(env.EnvelopeID)
	if err != nil || replayed {
		t.Fatalf("Verify mutated replay state: replayed=%v err=%v", replayed, err)
	}
	replayEntries, err := os.ReadDir(filepath.Join(mbDir, replayDirName))
	if err != nil || len(replayEntries) != 0 {
		t.Fatalf("expected empty replay directory after Verify, got %d entries (err=%v)", len(replayEntries), err)
	}

	// Mailbox.Open must still succeed once after Verify, then suppress replay.
	if _, err := mb.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: now.Add(time.Minute)}); err != nil {
		t.Fatalf("Open after Verify: %v", err)
	}
	if _, err := mb.Open(env.EnvelopeID, bob, alice.Public, OpenOptions{Now: now.Add(time.Minute)}); !errors.Is(err, ErrReplay) {
		t.Fatalf("second Open err = %v, want ErrReplay", err)
	}

	// Verify rejects wrong sender, invalid signature, wrong recipient, future clock skew, expiry, and oversized bounded input.
	if err := Verify(env, bob.Public, carol.Public, OpenOptions{Now: now}); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("Verify wrong sender err = %v, want ErrSenderMismatch", err)
	}
	if err := Verify(env, carol.Public, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("Verify wrong recipient err = %v, want ErrWrongRecipient", err)
	}
	if err := Verify(env, bob.Public, alice.Public, OpenOptions{Now: now.Add(-10 * time.Minute)}); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("Verify future created_at err = %v, want ErrNotYetValid", err)
	}
	if err := Verify(env, bob.Public, alice.Public, OpenOptions{Now: now.Add(10 * time.Minute)}); !errors.Is(err, ErrExpired) {
		t.Fatalf("Verify expired err = %v, want ErrExpired", err)
	}
	tampered := *env
	tampered.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339Nano)
	if err := Verify(&tampered, bob.Public, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify tampered expiry err = %v, want ErrInvalidSignature", err)
	}

	// UnmarshalEnvelopeBounded enforces cap before JSON decoding.
	rawEnv, err := MarshalEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	if _, err := UnmarshalEnvelopeBounded(rawEnv, len(rawEnv)-1); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("UnmarshalEnvelopeBounded over cap err = %v, want ErrInvalidEnvelope", err)
	}
	if _, err := UnmarshalEnvelopeBounded(nil, MaxEnvelopeBytes); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("UnmarshalEnvelopeBounded empty err = %v, want ErrInvalidEnvelope", err)
	}

	// Open delegates to Verify and preserves error when recipient private key fails validation.
	if _, err := Open(env, nil, alice.Public, OpenOptions{Now: now}); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("Open nil recipient err = %v, want ErrInvalidIdentity", err)
	}
}

func TestTransferDescriptorValidationAndTamperRejection(t *testing.T) {
	alice := deterministicIdentity("alice-td", 0x13, 0x23)
	bob := deterministicIdentity("bob-td", 0x33, 0x43)
	carol := deterministicIdentity("carol-td", 0x53, 0x63)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)

	env := deterministicGoldenEnvelope(alice, bob.Public, now)
	// Golden envelope uses alice-golden/bob-golden; create matching envelope for alice-td/bob-td.
	inv := Invitation{
		Schema:       InvitationSchema,
		InvitationID: "inv-td-1",
		WorkRef:      "nexum:task/td-1",
		Action:       "review",
		Summary:      "Transfer descriptor test envelope",
	}
	env, err := Seal(alice, bob.Public, inv, SealOptions{Now: now, TTL: time.Hour})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	envBytes, err := MarshalEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}

	// Wrong signer rejected.
	if _, err := NewTransferDescriptor(carol, env, envBytes, TransferDescriptorOptions{Now: now}); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("NewTransferDescriptor wrong signer err = %v, want ErrSenderMismatch", err)
	}
	// Descriptor expiry exceeding envelope expiry rejected.
	if _, err := NewTransferDescriptor(alice, env, envBytes, TransferDescriptorOptions{
		Now:       now,
		ExpiresAt: now.Add(2 * time.Hour),
	}); !errors.Is(err, ErrInvalidDescriptor) {
		t.Fatalf("NewTransferDescriptor over-long expiry err = %v, want ErrInvalidDescriptor", err)
	}
	// Mismatched serialized bytes rejected.
	otherBytes := append([]byte(nil), envBytes...)
	otherBytes = bytes.Replace(otherBytes, []byte(env.EnvelopeID), []byte("env-other"), 1)
	if _, err := NewTransferDescriptor(alice, env, otherBytes, TransferDescriptorOptions{Now: now}); !errors.Is(err, ErrInvalidDescriptor) {
		t.Fatalf("NewTransferDescriptor mismatched bytes err = %v, want ErrInvalidDescriptor", err)
	}

	desc, err := NewTransferDescriptor(alice, env, envBytes, TransferDescriptorOptions{
		Now:       now,
		ExpiresAt: now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("NewTransferDescriptor: %v", err)
	}

	// Tamper checks.
	flipB64 := func(s string) string {
		raw, _ := base64.StdEncoding.DecodeString(s)
		raw[0] ^= 0x01
		return base64.StdEncoding.EncodeToString(raw)
	}
	tamperCases := []struct {
		name    string
		mutate  func(*TransferDescriptor)
		wantErr error
	}{
		{"schema", func(d *TransferDescriptor) { d.Schema = "bad" }, ErrInvalidDescriptor},
		{"file_size zero", func(d *TransferDescriptor) { d.FileSize = 0 }, ErrInvalidDescriptor},
		{"file_sha256", func(d *TransferDescriptor) { d.FileSHA256 = "sha256:" + strings.Repeat("0", 64) }, ErrInvalidSignature},
		{"envelope_digest", func(d *TransferDescriptor) { d.EnvelopeDigest = "sha256:" + strings.Repeat("0", 64) }, ErrInvalidSignature},
		{"expires_at extended", func(d *TransferDescriptor) { d.ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano) }, ErrInvalidSignature},
		{"sender_id modified", func(d *TransferDescriptor) { d.SenderID = "carol-td" }, ErrSenderMismatch},
		{"recipient_id modified", func(d *TransferDescriptor) { d.RecipientID = "carol-td" }, ErrInvalidSignature},
		{"signature flipped", func(d *TransferDescriptor) { d.Signature = flipB64(d.Signature) }, ErrInvalidSignature},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			mut := *desc
			tc.mutate(&mut)
			err := VerifyTransferDescriptor(&mut, bob.Public, alice.Public, TransferVerifyOptions{Now: now})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyTransferDescriptor(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// Local maxBytes limit, expiry, and wrong recipient.
	if err := VerifyTransferDescriptor(desc, bob.Public, alice.Public, TransferVerifyOptions{
		Now:      now,
		MaxBytes: desc.FileSize - 1,
	}); !errors.Is(err, ErrInvalidDescriptor) {
		t.Fatalf("MaxBytes exceeded err = %v, want ErrInvalidDescriptor", err)
	}
	if err := VerifyTransferDescriptor(desc, bob.Public, alice.Public, TransferVerifyOptions{
		Now: now.Add(30 * time.Minute),
	}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired descriptor err = %v, want ErrExpired", err)
	}
	if err := VerifyTransferDescriptor(desc, carol.Public, alice.Public, TransferVerifyOptions{
		Now: now,
	}); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("wrong recipient descriptor err = %v, want ErrWrongRecipient", err)
	}

	// VerifyTransferDescriptorBytes detects modified file bytes even with valid formatting changes.
	padded := append(append([]byte(nil), envBytes...), '\n')
	if err := VerifyTransferDescriptorBytes(desc, padded, MaxEnvelopeBytes); !errors.Is(err, ErrInvalidDescriptor) {
		t.Fatalf("VerifyTransferDescriptorBytes padded err = %v, want ErrInvalidDescriptor", err)
	}
	sameLenTampered := append([]byte(nil), envBytes...)
	sameLenTampered[len(sameLenTampered)-2] = ' '
	if err := VerifyTransferDescriptorBytes(desc, sameLenTampered, MaxEnvelopeBytes); !errors.Is(err, ErrInvalidDescriptor) {
		t.Fatalf("VerifyTransferDescriptorBytes sameLenTampered err = %v, want ErrInvalidDescriptor", err)
	}
}

func TestDepositReceiptValidationAndTamperRejection(t *testing.T) {
	alice := deterministicIdentity("alice-rcpt", 0x14, 0x24)
	bob := deterministicIdentity("bob-rcpt", 0x34, 0x44)
	dropHost := deterministicIdentity("drop-rcpt", 0x54, 0x64)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)

	env, err := Seal(alice, bob.Public, Invitation{
		Schema:       InvitationSchema,
		InvitationID: "inv-rcpt-1",
		WorkRef:      "nexum:task/rcpt-1",
		Action:       "review",
		Summary:      "Deposit receipt test envelope",
	}, SealOptions{Now: now, TTL: time.Hour})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Drop host CANNOT create a deposited_recipient receipt.
	if _, err := NewDepositReceipt(dropHost, env, DepositStageDepositedRecipient, now); !errors.Is(err, ErrWrongRecipient) || !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("dropHost creating deposited_recipient err = %v, want ErrInvalidReceipt & ErrWrongRecipient", err)
	}
	// Invalid stage rejected.
	if _, err := NewDepositReceipt(bob, env, "opened", now); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("invalid stage err = %v, want ErrInvalidReceipt", err)
	}

	rcpt, err := NewDepositReceipt(bob, env, DepositStageDepositedRecipient, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("NewDepositReceipt bob: %v", err)
	}

	// Re-signing deposited_recipient with dropHost key fails recipient/signer binding even with valid dropHost signature!
	forged := *rcpt
	forged.SignerID = dropHost.ID
	forged.SignerFingerprint = dropHost.Public.Fingerprint
	parsed, err := parseDepositReceipt(&DepositReceipt{
		Schema:               forged.Schema,
		EnvelopeID:           forged.EnvelopeID,
		EnvelopeDigest:       forged.EnvelopeDigest,
		SenderID:             forged.SenderID,
		SenderFingerprint:    forged.SenderFingerprint,
		RecipientID:          forged.RecipientID,
		RecipientFingerprint: forged.RecipientFingerprint,
		SignerID:             forged.SignerID,
		SignerFingerprint:    forged.SignerFingerprint,
		Stage:                DepositStageStagedDropHost,
		Timestamp:            forged.Timestamp,
		Signature:            forged.Signature,
	})
	if err != nil {
		t.Fatalf("parseDepositReceipt helper: %v", err)
	}
	dropEd, _ := dropHost.Ed25519PrivateKey()
	forged.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(dropEd, buildDepositReceiptSigInput(&forged, parsed.timestamp)))
	if err := VerifyDepositReceipt(&forged, dropHost.Public, alice.Public, bob.Public, OpenOptions{Now: now.Add(2 * time.Minute)}); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("forged deposited_recipient by dropHost err = %v, want ErrWrongRecipient", err)
	}

	// Tampered timestamp / stage / digest rejected.
	tamperStage := *rcpt
	tamperStage.Stage = DepositStageStagedDropHost
	if err := VerifyDepositReceipt(&tamperStage, bob.Public, alice.Public, bob.Public, OpenOptions{Now: now.Add(2 * time.Minute)}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered stage err = %v, want ErrInvalidSignature", err)
	}

	// Future timestamp beyond clock skew rejected.
	futureRcpt, err := NewDepositReceipt(bob, env, DepositStageDepositedRecipient, now.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("NewDepositReceipt future: %v", err)
	}
	if err := VerifyDepositReceipt(futureRcpt, bob.Public, alice.Public, bob.Public, OpenOptions{Now: now}); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("future receipt err = %v, want ErrNotYetValid", err)
	}

	// Unmarshal rejects unknown JSON fields.
	badJSON := strings.Replace(goldenRecipientReceiptJSON, `"stage":`, `"extra": "nope", "stage":`, 1)
	if _, err := UnmarshalDepositReceipt([]byte(badJSON)); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("unknown field receipt err = %v, want ErrInvalidReceipt", err)
	}
}
