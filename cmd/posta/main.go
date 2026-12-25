package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/posta"
)

const reportSchema = "agent-report/v1"

type agentReport struct {
	Schema  string         `json:"schema"`
	Project string         `json:"project"`
	Status  string         `json:"status"`
	Summary string         `json:"summary"`
	Result  map[string]any `json:"result"`
}

type kvFlag map[string]string

func (k *kvFlag) String() string {
	if k == nil || len(*k) == 0 {
		return ""
	}
	parts := make([]string, 0, len(*k))
	for key, val := range *k {
		parts = append(parts, key+"="+val)
	}
	return strings.Join(parts, ",")
}

func (k *kvFlag) Set(raw string) error {
	key, val, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(val) == "" {
		return fmt.Errorf("expected key=value, got %q", raw)
	}
	if *k == nil {
		*k = make(map[string]string)
	}
	(*k)[strings.TrimSpace(key)] = strings.TrimSpace(val)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "pin":
		return runPin(args[1:], stdout, stderr)
	case "deposit":
		return runDeposit(args[1:], stdout, stderr)
	case "list":
		return runList(args[1:], stdout, stderr)
	case "open":
		return runOpen(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "descriptor":
		return runDescriptor(args[1:], stdout, stderr)
	case "receipt":
		return runReceipt(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "posta: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: posta <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  demo     Run offline store-and-forward self-test and emit one agent-report/v1 JSON object")
	fmt.Fprintln(w, "  keygen   Generate an Ed25519+X25519 test identity pair (private 0600, public 0644)")
	fmt.Fprintln(w, "  pin      Pin a peer's public identity into a local pin directory")
	fmt.Fprintln(w, "  deposit  Seal and atomically deposit a structured work invitation into a mailbox")
	fmt.Fprintln(w, "  list        List sealed envelope metadata in a local mailbox without decrypting")
	fmt.Fprintln(w, "  open        Verify pinned sender, decrypt for recipient, and enforce replay suppression")
	fmt.Fprintln(w, "  verify      Verify envelope structure, pinned sender signature, recipient, and expiry without decrypting")
	fmt.Fprintln(w, "  descriptor  Create or verify a signed TransferDescriptor binding exact file bytes")
	fmt.Fprintln(w, "  receipt     Create or verify a signed DepositReceipt for drop-host or recipient delivery")
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "posta demo: does not accept positional arguments")
		return 2
	}

	report, err := executeDemo()
	if err != nil {
		errReport := agentReport{
			Schema:  reportSchema,
			Project: "posta",
			Status:  "error",
			Summary: fmt.Sprintf("Offline posta mailbox demo failed: %v", err),
			Result: map[string]any{
				"error": err.Error(),
			},
		}
		_ = writeCompactJSON(stdout, errReport)
		return 1
	}

	if err := writeCompactJSON(stdout, report); err != nil {
		fmt.Fprintf(stderr, "posta demo: encode report: %v\n", err)
		return 1
	}
	return 0
}

func executeDemo() (agentReport, error) {
	tmpDir, err := os.MkdirTemp("", "posta-demo-*")
	if err != nil {
		return agentReport{}, fmt.Errorf("create temp workspace: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Now().UTC().Truncate(time.Second)
	currentTime := now
	clock := func() time.Time { return currentTime }

	// 1. Generate test identities (private keys stay in temp dir and are never emitted).
	alice, err := posta.GenerateIdentity("alice-coordinator")
	if err != nil {
		return agentReport{}, err
	}
	bob, err := posta.GenerateIdentity("bob-verifier")
	if err != nil {
		return agentReport{}, err
	}
	mallory, err := posta.GenerateIdentity("mallory-wrong-receiver")
	if err != nil {
		return agentReport{}, err
	}

	// 2. Pin public identities separately (trust-on-explicit-pin).
	pins, err := posta.OpenPinStore(filepath.Join(tmpDir, "pins"))
	if err != nil {
		return agentReport{}, err
	}
	if err := pins.Pin(alice.Public); err != nil {
		return agentReport{}, err
	}
	if err := pins.Pin(bob.Public); err != nil {
		return agentReport{}, err
	}

	// 3. Initialize opt-in local mailbox directory.
	mailboxDir := filepath.Join(tmpDir, "mailbox")
	mb, err := posta.OpenMailboxWithClock(mailboxDir, clock)
	if err != nil {
		return agentReport{}, err
	}

	// 4. Seal and atomically deposit a structured work invitation (no transcript capture).
	inv := posta.Invitation{
		Schema:       posta.InvitationSchema,
		InvitationID: "inv-demo-0001",
		WorkRef:      "nexum:task/posta-milestone-review",
		Action:       "review",
		Scope:        []string{"envelope.go", "mailbox.go"},
		Summary:      "Verify local mailbox encryption, pinned sender signature, and replay ledger",
		ArtifactDigests: map[string]string{
			"spec": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		ReplyMailbox: "local://alice-coordinator/inbox",
		Constraints: map[string]string{
			"delivery_mode": "offline-local",
			"policy":        "structured-only",
		},
	}

	env, _, err := mb.DepositInvitation(alice, bob.Public, inv, posta.SealOptions{
		Now: now,
		TTL: 15 * time.Minute,
	})
	if err != nil {
		return agentReport{}, err
	}

	// 4b. Verify public Verify helper succeeds without decrypting or mutating replay state.
	if err := posta.Verify(env, bob.Public, alice.Public, posta.OpenOptions{Now: now}); err != nil {
		return agentReport{}, fmt.Errorf("public verify failed: %w", err)
	}
	if replayedAfterVerify, err := mb.IsReplayed(env.EnvelopeID); err != nil || replayedAfterVerify {
		return agentReport{}, fmt.Errorf("public verify mutated replay state (replayed=%v err=%v)", replayedAfterVerify, err)
	}

	// 4c. Validate versioned workflow profile codec, signed TransferDescriptor, and DepositReceipt.
	profileInv, err := posta.ContactProfile{
		Contact:    bob.ID,
		Purpose:    "Confirm Stage 1 profile codec and signed descriptor/receipt bindings",
		ReplyScope: "conversation_only",
		Revision:   1,
	}.ToInvitation(posta.InvitationMeta{
		InvitationID: "inv-demo-profile-0001",
		WorkRef:      "posta:contact/" + bob.ID,
		Summary:      "Stage 1 contact.v1 profile round-trip verification",
	})
	if err != nil {
		return agentReport{}, fmt.Errorf("profile encode failed: %w", err)
	}
	if _, err := posta.DecodeProfile(profileInv); err != nil {
		return agentReport{}, fmt.Errorf("profile decode failed: %w", err)
	}
	envBytes, err := posta.MarshalEnvelope(env)
	if err != nil {
		return agentReport{}, err
	}
	desc, err := posta.NewTransferDescriptor(alice, env, envBytes, posta.TransferDescriptorOptions{Now: now})
	if err != nil {
		return agentReport{}, fmt.Errorf("transfer descriptor sign failed: %w", err)
	}
	if err := posta.VerifyTransferDescriptor(desc, bob.Public, alice.Public, posta.TransferVerifyOptions{
		Now:      now,
		MaxBytes: posta.MaxEnvelopeBytes,
	}); err != nil {
		return agentReport{}, fmt.Errorf("transfer descriptor verify failed: %w", err)
	}
	if err := posta.VerifyTransferDescriptorBytes(desc, envBytes, posta.MaxEnvelopeBytes); err != nil {
		return agentReport{}, fmt.Errorf("transfer descriptor bytes verify failed: %w", err)
	}
	rcpt, err := posta.NewDepositReceipt(bob, env, posta.DepositStageDepositedRecipient, now)
	if err != nil {
		return agentReport{}, fmt.Errorf("deposit receipt sign failed: %w", err)
	}
	if err := posta.VerifyDepositReceipt(rcpt, bob.Public, alice.Public, bob.Public, posta.OpenOptions{Now: now}); err != nil {
		return agentReport{}, fmt.Errorf("deposit receipt verify failed: %w", err)
	}

	// 5. Verify atomic no-overwrite rejects duplicate deposit.
	_, dupErr := mb.Deposit(env)
	duplicateRejected := errors.Is(dupErr, posta.ErrAlreadyExists)
	if !duplicateRejected {
		return agentReport{}, fmt.Errorf("expected ErrAlreadyExists on duplicate deposit, got %v", dupErr)
	}

	// 6. Verify wrong recipient is rejected without poisoning Bob's replay ledger.
	_, wrongErr := mb.OpenWithPinStore(env.EnvelopeID, mallory, pins, posta.OpenOptions{Now: now})
	wrongRecipientRejected := errors.Is(wrongErr, posta.ErrWrongRecipient)
	if !wrongRecipientRejected {
		return agentReport{}, fmt.Errorf("expected ErrWrongRecipient for mallory, got %v", wrongErr)
	}

	// 7. Verify metadata/expiry tamper is rejected before decryption.
	tampered := *env
	tampered.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339Nano)
	_, tamperErr := posta.Open(&tampered, bob, alice.Public, posta.OpenOptions{Now: now})
	tamperRejected := errors.Is(tamperErr, posta.ErrInvalidSignature)
	if !tamperRejected {
		return agentReport{}, fmt.Errorf("expected ErrInvalidSignature on tampered expiry, got %v", tamperErr)
	}

	// 8. Open for the legitimate recipient using separately pinned sender identity.
	opened, err := mb.OpenWithPinStore(env.EnvelopeID, bob, pins, posta.OpenOptions{Now: now})
	if err != nil {
		return agentReport{}, fmt.Errorf("legitimate open failed: %w", err)
	}
	if opened.Invitation.InvitationID != inv.InvitationID || opened.Invitation.WorkRef != inv.WorkRef {
		return agentReport{}, errors.New("opened invitation content mismatch")
	}

	// 9. Reopen mailbox from disk (fresh handle) and verify replay suppression persists.
	reopenedMB, err := posta.OpenMailboxWithClock(mailboxDir, clock)
	if err != nil {
		return agentReport{}, err
	}
	_, replayErr := reopenedMB.OpenWithPinStore(env.EnvelopeID, bob, pins, posta.OpenOptions{Now: now})
	replayRejected := errors.Is(replayErr, posta.ErrReplay)
	if !replayRejected {
		return agentReport{}, fmt.Errorf("expected ErrReplay after mailbox reopen, got %v", replayErr)
	}

	// 10. Deposit a short-lived invitation, advance clock past expiry, and verify rejection.
	shortInv := posta.Invitation{
		Schema:       posta.InvitationSchema,
		InvitationID: "inv-demo-expiry",
		WorkRef:      "nexum:task/short-ttl-check",
		Action:       "verify",
		Summary:      "Short-lived work invitation to verify bound expiry enforcement",
	}
	shortEnv, _, err := reopenedMB.DepositInvitation(alice, bob.Public, shortInv, posta.SealOptions{
		Now: now,
		TTL: 1 * time.Minute,
	})
	if err != nil {
		return agentReport{}, err
	}
	currentTime = now.Add(2 * time.Minute)
	_, expErr := reopenedMB.OpenWithPinStore(shortEnv.EnvelopeID, bob, pins, posta.OpenOptions{Now: currentTime})
	expiryRejected := errors.Is(expErr, posta.ErrExpired)
	if !expiryRejected {
		return agentReport{}, fmt.Errorf("expected ErrExpired after TTL elapsed, got %v", expErr)
	}

	return agentReport{
		Schema:  reportSchema,
		Project: "posta",
		Status:  "ok",
		Summary: "Sealed, atomically deposited, and opened a signed structured work invitation in a local mailbox while rejecting overwrite, wrong recipient, tamper, replay after reopen, and expiry.",
		Result: map[string]any{
			"envelope_version":         posta.EnvelopeVersion,
			"cipher_suite":             posta.CipherSuite,
			"envelope_id":              opened.EnvelopeID,
			"envelope_digest":          opened.EnvelopeDigest,
			"invitation_id":            opened.Invitation.InvitationID,
			"work_ref":                 opened.Invitation.WorkRef,
			"action":                   opened.Invitation.Action,
			"sender_id":                opened.SenderID,
			"sender_fingerprint":       alice.Public.Fingerprint,
			"recipient_id":             opened.RecipientID,
			"recipient_fingerprint":    bob.Public.Fingerprint,
			"transcript_capture":       false,
			"duplicate_rejected":       duplicateRejected,
			"wrong_recipient_rejected": wrongRecipientRejected,
			"tamper_rejected":          tamperRejected,
			"replay_rejected":          replayRejected,
			"expiry_rejected":          expiryRejected,
			"public_verify_ok":         true,
			"profile_validated":        true,
			"descriptor_verified":      true,
			"receipt_verified":         true,
		},
	}, nil
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "Identity identifier (ASCII alphanumeric, '.', '_', '-')")
	privPath := fs.String("private", "", "Output path for private identity JSON (mode 0600)")
	pubPath := fs.String("public", "", "Output path for shareable public identity JSON (mode 0644)")
	force := fs.Bool("force", false, "Allow overwriting existing key files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*id) == "" || strings.TrimSpace(*privPath) == "" || strings.TrimSpace(*pubPath) == "" {
		fmt.Fprintln(stderr, "posta keygen: --id, --private, and --public are required")
		return 2
	}

	sameDest, err := sameDestinationPath(*privPath, *pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta keygen: resolve output paths: %v\n", err)
		return 1
	}
	if sameDest {
		fmt.Fprintln(stderr, "posta keygen: --private and --public must not resolve to the same destination")
		return 2
	}

	priv, err := posta.GenerateIdentity(*id)
	if err != nil {
		fmt.Fprintf(stderr, "posta keygen: %v\n", err)
		return 1
	}
	if err := posta.SavePrivateIdentity(*privPath, priv, *force); err != nil {
		fmt.Fprintf(stderr, "posta keygen: save private key: %v\n", err)
		return 1
	}
	if err := posta.SavePublicIdentity(*pubPath, priv.Public, *force); err != nil {
		if !*force {
			_ = os.Remove(*privPath)
		}
		fmt.Fprintf(stderr, "posta keygen: save public key: %v\n", err)
		return 1
	}

	out := map[string]any{
		"id":           priv.ID,
		"fingerprint":  priv.Public.Fingerprint,
		"private_path": *privPath,
		"public_path":  *pubPath,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta keygen: %v\n", err)
		return 1
	}
	return 0
}

func runPin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pinsDir := fs.String("pins", "", "Path to local pin store directory")
	pubPath := fs.String("public", "", "Path to peer public identity JSON file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*pinsDir) == "" || strings.TrimSpace(*pubPath) == "" {
		fmt.Fprintln(stderr, "posta pin: --pins and --public are required")
		return 2
	}

	pub, err := posta.LoadPublicIdentity(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta pin: %v\n", err)
		return 1
	}
	store, err := posta.OpenPinStore(*pinsDir)
	if err != nil {
		fmt.Fprintf(stderr, "posta pin: %v\n", err)
		return 1
	}
	if err := store.Pin(pub); err != nil {
		fmt.Fprintf(stderr, "posta pin: %v\n", err)
		return 1
	}

	out := map[string]any{
		"pinned":      true,
		"id":          pub.ID,
		"fingerprint": pub.Fingerprint,
		"pins_dir":    *pinsDir,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta pin: %v\n", err)
		return 1
	}
	return 0
}

func runDeposit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("deposit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mailboxDir := fs.String("mailbox", "", "Path to local mailbox directory")
	senderKeyPath := fs.String("sender-key", "", "Path to sender private identity JSON")
	recipientPubPath := fs.String("recipient-pub", "", "Path to recipient public identity JSON")
	pinsDir := fs.String("pins", "", "Optional pin store directory (used with --recipient-id)")
	recipientID := fs.String("recipient-id", "", "Optional pinned recipient ID (used with --pins)")
	workRef := fs.String("work-ref", "", "Structured work reference (e.g. nexum:task/review-1)")
	action := fs.String("action", "review", "Work action: attest|audit|handoff|implement|review|triage|verify")
	summary := fs.String("summary", "", "Single-line summary (no transcripts)")
	scopeCSV := fs.String("scope", "", "Optional comma-separated target scope paths")
	invID := fs.String("invitation-id", "", "Optional invitation ID (auto-generated if omitted)")
	envID := fs.String("envelope-id", "", "Optional envelope ID (auto-generated if omitted)")
	replyMailbox := fs.String("reply-mailbox", "", "Optional opt-in reply mailbox reference")
	profile := fs.String("profile", "", "Optional versioned workflow profile (contact.v1|reproduce.v1|study.v1|recheck.v1|peer-card.v1|compute.v1|response.v1)")
	ttl := fs.Duration("ttl", time.Hour, "Envelope TTL duration (e.g. 15m, 1h)")
	var digests kvFlag
	var constraints kvFlag
	fs.Var(&digests, "digest", "Optional artifact digest binding key=sha256:... (repeatable)")
	fs.Var(&constraints, "constraint", "Optional structured constraint key=value (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*mailboxDir) == "" || strings.TrimSpace(*senderKeyPath) == "" ||
		strings.TrimSpace(*workRef) == "" || strings.TrimSpace(*summary) == "" {
		fmt.Fprintln(stderr, "posta deposit: --mailbox, --sender-key, --work-ref, and --summary are required")
		return 2
	}

	recPubPath := strings.TrimSpace(*recipientPubPath)
	pinsPath := strings.TrimSpace(*pinsDir)
	recID := strings.TrimSpace(*recipientID)
	pubMode := recPubPath != ""
	pinMode := pinsPath != "" || recID != ""
	if pubMode && pinMode {
		fmt.Fprintln(stderr, "posta deposit: --recipient-pub cannot be combined with --pins or --recipient-id")
		return 2
	}
	if !pubMode && !pinMode {
		fmt.Fprintln(stderr, "posta deposit: provide either --recipient-pub or both --pins and --recipient-id")
		return 2
	}
	if pinMode && (pinsPath == "" || recID == "") {
		fmt.Fprintln(stderr, "posta deposit: --pins and --recipient-id must both be provided")
		return 2
	}

	var recipientPub posta.PublicIdentity
	var err error
	if pubMode {
		recipientPub, err = posta.LoadPublicIdentity(recPubPath)
	} else {
		var store *posta.PinStore
		store, err = posta.OpenPinStore(pinsPath)
		if err == nil {
			recipientPub, err = store.Lookup(recID)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "posta deposit: load recipient: %v\n", err)
		return 1
	}

	senderPriv, err := posta.LoadPrivateIdentity(*senderKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta deposit: load sender: %v\n", err)
		return 1
	}

	invitationID := strings.TrimSpace(*invID)
	if invitationID == "" {
		invitationID, err = posta.NewInvitationID()
		if err != nil {
			fmt.Fprintf(stderr, "posta deposit: %v\n", err)
			return 1
		}
	}

	var scope []string
	if strings.TrimSpace(*scopeCSV) != "" {
		for _, part := range strings.Split(*scopeCSV, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				scope = append(scope, p)
			}
		}
	}

	constraintMap := map[string]string(constraints)
	if prof := strings.TrimSpace(*profile); prof != "" {
		if existing, ok := constraintMap["profile"]; ok && existing != prof {
			fmt.Fprintf(stderr, "posta deposit: --profile %q conflicts with --constraint profile=%q\n", prof, existing)
			return 2
		}
		if constraintMap == nil {
			constraintMap = make(map[string]string)
		}
		constraintMap["profile"] = prof
	}

	inv := posta.Invitation{
		Schema:          posta.InvitationSchema,
		InvitationID:    invitationID,
		WorkRef:         *workRef,
		Action:          *action,
		Scope:           scope,
		Summary:         *summary,
		ArtifactDigests: map[string]string(digests),
		ReplyMailbox:    *replyMailbox,
		Constraints:     constraintMap,
	}
	if constraintMap["profile"] != "" {
		if err := posta.ValidateProfile(inv); err != nil {
			fmt.Fprintf(stderr, "posta deposit: %v\n", err)
			return 1
		}
	}

	mb, err := posta.OpenMailbox(*mailboxDir)
	if err != nil {
		fmt.Fprintf(stderr, "posta deposit: %v\n", err)
		return 1
	}

	env, path, err := mb.DepositInvitation(senderPriv, recipientPub, inv, posta.SealOptions{
		EnvelopeID: *envID,
		TTL:        *ttl,
	})
	if err != nil {
		fmt.Fprintf(stderr, "posta deposit: %v\n", err)
		return 1
	}
	digest, err := env.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "posta deposit: %v\n", err)
		return 1
	}

	out := map[string]any{
		"deposited":       true,
		"envelope_id":     env.EnvelopeID,
		"envelope_digest": digest,
		"invitation_id":   inv.InvitationID,
		"sender_id":       env.SenderID,
		"recipient_id":    env.RecipientID,
		"expires_at":      env.ExpiresAt,
		"path":            path,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta deposit: %v\n", err)
		return 1
	}
	return 0
}

func runList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mailboxDir := fs.String("mailbox", "", "Path to local mailbox directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*mailboxDir) == "" {
		fmt.Fprintln(stderr, "posta list: --mailbox is required")
		return 2
	}

	mb, err := posta.OpenMailbox(*mailboxDir)
	if err != nil {
		fmt.Fprintf(stderr, "posta list: %v\n", err)
		return 1
	}
	items, err := mb.List()
	if err != nil {
		fmt.Fprintf(stderr, "posta list: %v\n", err)
		return 1
	}
	if items == nil {
		items = []posta.EnvelopeSummary{}
	}

	out := map[string]any{
		"mailbox":   mb.Dir(),
		"count":     len(items),
		"envelopes": items,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta list: %v\n", err)
		return 1
	}
	return 0
}

func runOpen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mailboxDir := fs.String("mailbox", "", "Path to local mailbox directory")
	envelopeID := fs.String("envelope", "", "Envelope ID to open")
	recipientKeyPath := fs.String("recipient-key", "", "Path to recipient private identity JSON")
	senderPubPath := fs.String("sender-pub", "", "Path to separately pinned sender public identity JSON")
	pinsDir := fs.String("pins", "", "Path to local pin store directory (alternative to --sender-pub)")
	requireProfile := fs.Bool("require-profile", false, "Require invitation to pass allowlisted workflow profile validation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*mailboxDir) == "" || strings.TrimSpace(*envelopeID) == "" ||
		strings.TrimSpace(*recipientKeyPath) == "" {
		fmt.Fprintln(stderr, "posta open: --mailbox, --envelope, and --recipient-key are required")
		return 2
	}
	senderPub := strings.TrimSpace(*senderPubPath)
	pinsPath := strings.TrimSpace(*pinsDir)
	pubMode := senderPub != ""
	pinMode := pinsPath != ""
	if pubMode && pinMode {
		fmt.Fprintln(stderr, "posta open: --sender-pub and --pins are mutually exclusive")
		return 2
	}
	if !pubMode && !pinMode {
		fmt.Fprintln(stderr, "posta open: provide either --sender-pub or --pins for separately pinned sender verification")
		return 2
	}

	recipientPriv, err := posta.LoadPrivateIdentity(*recipientKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta open: load recipient key: %v\n", err)
		return 1
	}
	mb, err := posta.OpenMailbox(*mailboxDir)
	if err != nil {
		fmt.Fprintf(stderr, "posta open: %v\n", err)
		return 1
	}

	var loadedSenderPub posta.PublicIdentity
	var pins *posta.PinStore
	if pubMode {
		loadedSenderPub, err = posta.LoadPublicIdentity(senderPub)
		if err != nil {
			fmt.Fprintf(stderr, "posta open: load sender public identity: %v\n", err)
			return 1
		}
	} else {
		pins, err = posta.OpenPinStore(pinsPath)
		if err != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", err)
			return 1
		}
	}

	if *requireProfile {
		replayed, repErr := mb.IsReplayed(*envelopeID)
		if repErr != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", repErr)
			return 1
		}
		if !replayed {
			env, readErr := mb.ReadEnvelope(*envelopeID)
			if readErr != nil {
				fmt.Fprintf(stderr, "posta open: %v\n", readErr)
				return 1
			}
			checkSender := loadedSenderPub
			if !pubMode {
				checkSender, err = pins.Lookup(env.SenderID)
				if err != nil {
					fmt.Fprintf(stderr, "posta open: %v\n", err)
					return 1
				}
			}
			peeked, openErr := posta.Open(env, recipientPriv, checkSender, posta.OpenOptions{})
			if openErr != nil {
				fmt.Fprintf(stderr, "posta open: %v\n", openErr)
				return 1
			}
			if profErr := posta.ValidateProfile(peeked.Invitation); profErr != nil {
				fmt.Fprintf(stderr, "posta open: profile validation failed: %v\n", profErr)
				return 1
			}
		}
	}

	var opened *posta.OpenedInvitation
	if pubMode {
		opened, err = mb.Open(*envelopeID, recipientPriv, loadedSenderPub, posta.OpenOptions{})
		if err != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", err)
			return 1
		}
	} else {
		opened, err = mb.OpenWithPinStore(*envelopeID, recipientPriv, pins, posta.OpenOptions{})
		if err != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", err)
			return 1
		}
	}

	if err := writePrettyJSON(stdout, opened); err != nil {
		fmt.Fprintf(stderr, "posta open: %v\n", err)
		return 1
	}
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("envelope-file", "", "Path to serialized .posta.json envelope file")
	mailboxDir := fs.String("mailbox", "", "Path to local mailbox directory (alternative to --envelope-file)")
	envelopeID := fs.String("envelope", "", "Envelope ID inside --mailbox")
	senderPubPath := fs.String("sender-pub", "", "Path to pinned sender public identity JSON")
	recipientPubPath := fs.String("recipient-pub", "", "Path to recipient public identity JSON")
	pinsDir := fs.String("pins", "", "Path to local pin store directory")
	recipientID := fs.String("recipient-id", "", "Expected recipient ID inside --pins (when --recipient-pub is omitted)")
	maxBytes := fs.Int("max-bytes", posta.MaxEnvelopeBytes, "Maximum allowed serialized envelope bytes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "posta verify: does not accept positional arguments")
		return 2
	}

	env, raw, errCode, errMsg := loadEnvelopeFromCLI(*envFile, *mailboxDir, *envelopeID, *maxBytes)
	if errCode != 0 {
		fmt.Fprintf(stderr, "posta verify: %s\n", errMsg)
		return errCode
	}

	senderPub, code, msg := resolvePinnedKey("sender", *senderPubPath, *pinsDir, env.SenderID, "--sender-pub", strings.TrimSpace(*recipientID) != "")
	if code != 0 {
		fmt.Fprintf(stderr, "posta verify: %s\n", msg)
		return code
	}
	recipientPub, code, msg := resolveExplicitIdentity("recipient", *recipientPubPath, *pinsDir, *recipientID, "--recipient-pub", "--recipient-id")
	if code != 0 {
		fmt.Fprintf(stderr, "posta verify: %s\n", msg)
		return code
	}

	if err := posta.Verify(env, recipientPub, senderPub, posta.OpenOptions{}); err != nil {
		fmt.Fprintf(stderr, "posta verify: %v\n", err)
		return 1
	}
	digest, err := env.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "posta verify: %v\n", err)
		return 1
	}

	out := map[string]any{
		"verified":        true,
		"envelope_id":     env.EnvelopeID,
		"envelope_digest": digest,
		"file_sha256":     posta.BytesSHA256(raw),
		"file_size":       len(raw),
		"sender_id":       env.SenderID,
		"recipient_id":    env.RecipientID,
		"expires_at":      env.ExpiresAt,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta verify: %v\n", err)
		return 1
	}
	return 0
}

func runDescriptor(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "posta descriptor: expected subcommand (create|verify)")
		return 2
	}
	switch args[0] {
	case "create":
		return runDescriptorCreate(args[1:], stdout, stderr)
	case "verify":
		return runDescriptorVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "posta descriptor: unknown subcommand %q (expected create|verify)\n", args[0])
		return 2
	}
}

func runDescriptorCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("descriptor create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("envelope-file", "", "Path to exact serialized envelope JSON file")
	senderKeyPath := fs.String("sender-key", "", "Path to sender private identity JSON")
	outPath := fs.String("out", "", "Optional output path for TransferDescriptor JSON")
	force := fs.Bool("force", false, "Allow overwriting --out if it already exists")
	ttl := fs.Duration("ttl", 0, "Optional shorter descriptor lifetime cap from now")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*envFile) == "" || strings.TrimSpace(*senderKeyPath) == "" {
		fmt.Fprintln(stderr, "posta descriptor create: --envelope-file and --sender-key are required")
		return 2
	}
	if *ttl < 0 {
		fmt.Fprintln(stderr, "posta descriptor create: --ttl must not be negative")
		return 2
	}

	raw, err := os.ReadFile(*envFile)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: read envelope: %v\n", err)
		return 1
	}
	env, err := posta.UnmarshalEnvelopeBounded(raw, posta.MaxEnvelopeBytes)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: %v\n", err)
		return 1
	}
	senderPriv, err := posta.LoadPrivateIdentity(*senderKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: load sender key: %v\n", err)
		return 1
	}

	var opts posta.TransferDescriptorOptions
	if *ttl > 0 {
		now := time.Now().UTC()
		opts.Now = now
		opts.ExpiresAt = now.Add(*ttl)
	}
	desc, err := posta.NewTransferDescriptor(senderPriv, env, raw, opts)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: %v\n", err)
		return 1
	}
	data, err := posta.MarshalTransferDescriptor(desc)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: %v\n", err)
		return 1
	}
	if err := emitSignedJSON(stdout, *outPath, *force, data); err != nil {
		fmt.Fprintf(stderr, "posta descriptor create: %v\n", err)
		return 1
	}
	return 0
}

func runDescriptorVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("descriptor verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	descPath := fs.String("descriptor", "", "Path to TransferDescriptor JSON file")
	senderPubPath := fs.String("sender-pub", "", "Path to pinned sender public identity JSON")
	recipientPubPath := fs.String("recipient-pub", "", "Path to recipient public identity JSON")
	pinsDir := fs.String("pins", "", "Path to local pin store directory")
	recipientID := fs.String("recipient-id", "", "Expected recipient ID inside --pins (when --recipient-pub is omitted)")
	envFile := fs.String("envelope-file", "", "Optional serialized envelope file to verify exact bytes and digest")
	maxBytes := fs.Int64("max-bytes", posta.MaxEnvelopeBytes, "Maximum allowed serialized byte size (0 disables)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*descPath) == "" {
		fmt.Fprintln(stderr, "posta descriptor verify: --descriptor is required")
		return 2
	}

	rawDesc, err := os.ReadFile(*descPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor verify: read descriptor: %v\n", err)
		return 1
	}
	desc, err := posta.UnmarshalTransferDescriptor(rawDesc)
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor verify: %v\n", err)
		return 1
	}

	senderPub, code, msg := resolvePinnedKey("sender", *senderPubPath, *pinsDir, desc.SenderID, "--sender-pub", strings.TrimSpace(*recipientID) != "")
	if code != 0 {
		fmt.Fprintf(stderr, "posta descriptor verify: %s\n", msg)
		return code
	}
	recipientPub, code, msg := resolveExplicitIdentity("recipient", *recipientPubPath, *pinsDir, *recipientID, "--recipient-pub", "--recipient-id")
	if code != 0 {
		fmt.Fprintf(stderr, "posta descriptor verify: %s\n", msg)
		return code
	}

	if err := posta.VerifyTransferDescriptor(desc, recipientPub, senderPub, posta.TransferVerifyOptions{
		MaxBytes: *maxBytes,
	}); err != nil {
		fmt.Fprintf(stderr, "posta descriptor verify: %v\n", err)
		return 1
	}

	bytesVerified := false
	if ef := strings.TrimSpace(*envFile); ef != "" {
		envBytes, err := os.ReadFile(ef)
		if err != nil {
			fmt.Fprintf(stderr, "posta descriptor verify: read envelope file: %v\n", err)
			return 1
		}
		if err := posta.VerifyTransferDescriptorBytes(desc, envBytes, int(*maxBytes)); err != nil {
			fmt.Fprintf(stderr, "posta descriptor verify: %v\n", err)
			return 1
		}
		bytesVerified = true
	}

	fileHex, err := desc.FileSHA256Hex()
	if err != nil {
		fmt.Fprintf(stderr, "posta descriptor verify: %v\n", err)
		return 1
	}
	out := map[string]any{
		"verified":        true,
		"bytes_verified":  bytesVerified,
		"envelope_id":     desc.EnvelopeID,
		"envelope_digest": desc.EnvelopeDigest,
		"file_sha256":     desc.FileSHA256,
		"file_sha256_hex": fileHex,
		"file_size":       desc.FileSize,
		"sender_id":       desc.SenderID,
		"recipient_id":    desc.RecipientID,
		"expires_at":      desc.ExpiresAt,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta descriptor verify: %v\n", err)
		return 1
	}
	return 0
}

func runReceipt(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "posta receipt: expected subcommand (create|verify)")
		return 2
	}
	switch args[0] {
	case "create":
		return runReceiptCreate(args[1:], stdout, stderr)
	case "verify":
		return runReceiptVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "posta receipt: unknown subcommand %q (expected create|verify)\n", args[0])
		return 2
	}
}

func runReceiptCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("receipt create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	envFile := fs.String("envelope-file", "", "Path to serialized .posta.json envelope file")
	mailboxDir := fs.String("mailbox", "", "Path to local mailbox directory (alternative to --envelope-file)")
	envelopeID := fs.String("envelope", "", "Envelope ID inside --mailbox")
	signerKeyPath := fs.String("signer-key", "", "Path to receipt signer private identity JSON")
	stage := fs.String("stage", posta.DepositStageDepositedRecipient, "Deposit stage: staged_drop_host|deposited_recipient")
	outPath := fs.String("out", "", "Optional output path for DepositReceipt JSON")
	force := fs.Bool("force", false, "Allow overwriting --out if it already exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*signerKeyPath) == "" {
		fmt.Fprintln(stderr, "posta receipt create: --signer-key and either --envelope-file or --mailbox/--envelope are required")
		return 2
	}

	env, _, code, msg := loadEnvelopeFromCLI(*envFile, *mailboxDir, *envelopeID, posta.MaxEnvelopeBytes)
	if code != 0 {
		fmt.Fprintf(stderr, "posta receipt create: %s\n", msg)
		return code
	}
	signerPriv, err := posta.LoadPrivateIdentity(*signerKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta receipt create: load signer key: %v\n", err)
		return 1
	}

	rcpt, err := posta.NewDepositReceipt(signerPriv, env, strings.TrimSpace(*stage), time.Time{})
	if err != nil {
		fmt.Fprintf(stderr, "posta receipt create: %v\n", err)
		return 1
	}
	data, err := posta.MarshalDepositReceipt(rcpt)
	if err != nil {
		fmt.Fprintf(stderr, "posta receipt create: %v\n", err)
		return 1
	}
	if err := emitSignedJSON(stdout, *outPath, *force, data); err != nil {
		fmt.Fprintf(stderr, "posta receipt create: %v\n", err)
		return 1
	}
	return 0
}

func runReceiptVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rcptPath := fs.String("receipt", "", "Path to DepositReceipt JSON file")
	signerPubPath := fs.String("signer-pub", "", "Path to pinned receipt signer public identity JSON")
	senderPubPath := fs.String("sender-pub", "", "Path to pinned envelope sender public identity JSON")
	recipientPubPath := fs.String("recipient-pub", "", "Path to pinned envelope recipient public identity JSON")
	pinsDir := fs.String("pins", "", "Path to local pin store directory")
	senderID := fs.String("sender-id", "", "Expected sender ID inside --pins (when --sender-pub is omitted)")
	recipientID := fs.String("recipient-id", "", "Expected recipient ID inside --pins (when --recipient-pub is omitted)")
	envFile := fs.String("envelope-file", "", "Optional serialized envelope file to verify envelope_digest match")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*rcptPath) == "" {
		fmt.Fprintln(stderr, "posta receipt verify: --receipt is required")
		return 2
	}

	rawRcpt, err := os.ReadFile(*rcptPath)
	if err != nil {
		fmt.Fprintf(stderr, "posta receipt verify: read receipt: %v\n", err)
		return 1
	}
	rcpt, err := posta.UnmarshalDepositReceipt(rawRcpt)
	if err != nil {
		fmt.Fprintf(stderr, "posta receipt verify: %v\n", err)
		return 1
	}

	signerPub, code, msg := resolvePinnedKey("signer", *signerPubPath, *pinsDir, rcpt.SignerID, "--signer-pub", strings.TrimSpace(*senderID) != "" || strings.TrimSpace(*recipientID) != "")
	if code != 0 {
		fmt.Fprintf(stderr, "posta receipt verify: %s\n", msg)
		return code
	}
	senderPub, code, msg := resolveExplicitIdentity("sender", *senderPubPath, *pinsDir, *senderID, "--sender-pub", "--sender-id")
	if code != 0 {
		fmt.Fprintf(stderr, "posta receipt verify: %s\n", msg)
		return code
	}
	recipientPub, code, msg := resolveExplicitIdentity("recipient", *recipientPubPath, *pinsDir, *recipientID, "--recipient-pub", "--recipient-id")
	if code != 0 {
		fmt.Fprintf(stderr, "posta receipt verify: %s\n", msg)
		return code
	}

	if err := posta.VerifyDepositReceipt(rcpt, signerPub, senderPub, recipientPub, posta.OpenOptions{}); err != nil {
		fmt.Fprintf(stderr, "posta receipt verify: %v\n", err)
		return 1
	}

	envMatched := false
	if ef := strings.TrimSpace(*envFile); ef != "" {
		envBytes, err := os.ReadFile(ef)
		if err != nil {
			fmt.Fprintf(stderr, "posta receipt verify: read envelope file: %v\n", err)
			return 1
		}
		env, err := posta.UnmarshalEnvelopeBounded(envBytes, posta.MaxEnvelopeBytes)
		if err != nil {
			fmt.Fprintf(stderr, "posta receipt verify: %v\n", err)
			return 1
		}
		if err := rcpt.MatchesEnvelope(env); err != nil {
			fmt.Fprintf(stderr, "posta receipt verify: %v\n", err)
			return 1
		}
		envMatched = true
	}

	out := map[string]any{
		"verified":         true,
		"envelope_matched": envMatched,
		"envelope_id":      rcpt.EnvelopeID,
		"envelope_digest":  rcpt.EnvelopeDigest,
		"sender_id":        rcpt.SenderID,
		"recipient_id":     rcpt.RecipientID,
		"signer_id":        rcpt.SignerID,
		"stage":            rcpt.Stage,
		"timestamp":        rcpt.Timestamp,
	}
	if err := writePrettyJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "posta receipt verify: %v\n", err)
		return 1
	}
	return 0
}

func loadEnvelopeFromCLI(envFile, mailboxDir, envelopeID string, maxBytes int) (*posta.Envelope, []byte, int, string) {
	ef := strings.TrimSpace(envFile)
	mb := strings.TrimSpace(mailboxDir)
	id := strings.TrimSpace(envelopeID)
	fileMode := ef != ""
	mbMode := mb != "" || id != ""
	if fileMode && mbMode {
		return nil, nil, 2, "--envelope-file cannot be combined with --mailbox or --envelope"
	}
	if !fileMode && !mbMode {
		return nil, nil, 2, "provide either --envelope-file or both --mailbox and --envelope"
	}
	if mbMode && (mb == "" || id == "") {
		return nil, nil, 2, "--mailbox and --envelope must both be provided"
	}

	target := ef
	if mbMode {
		if strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
			return nil, nil, 1, fmt.Sprintf("%v: invalid envelope_id %q", posta.ErrInvalidEnvelope, id)
		}
		target = filepath.Join(mb, "inbox", id+".posta.json")
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, nil, 1, fmt.Sprintf("read envelope: %v", err)
	}
	env, err := posta.UnmarshalEnvelopeBounded(raw, maxBytes)
	if err != nil {
		return nil, nil, 1, err.Error()
	}
	if mbMode && env.EnvelopeID != id {
		return nil, nil, 1, fmt.Sprintf("%v: filename id %q does not match envelope_id %q", posta.ErrInvalidEnvelope, id, env.EnvelopeID)
	}
	return env, raw, 0, ""
}

func resolvePinnedKey(role, pubPath, pinsDir, targetID, pubFlag string, pinsOptional bool) (posta.PublicIdentity, int, string) {
	pub := strings.TrimSpace(pubPath)
	pins := strings.TrimSpace(pinsDir)
	if pub != "" && pins != "" && !pinsOptional {
		return posta.PublicIdentity{}, 2, fmt.Sprintf("%s and --pins are mutually exclusive for %s", pubFlag, role)
	}
	if pub == "" && pins == "" {
		return posta.PublicIdentity{}, 2, fmt.Sprintf("provide either %s or --pins for %s verification", pubFlag, role)
	}
	if pub != "" {
		id, err := posta.LoadPublicIdentity(pub)
		if err != nil {
			return posta.PublicIdentity{}, 1, fmt.Sprintf("load %s public identity: %v", role, err)
		}
		return id, 0, ""
	}
	store, err := posta.OpenPinStore(pins)
	if err != nil {
		return posta.PublicIdentity{}, 1, err.Error()
	}
	id, err := store.Lookup(targetID)
	if err != nil {
		return posta.PublicIdentity{}, 1, err.Error()
	}
	return id, 0, ""
}

func resolveExplicitIdentity(role, pubPath, pinsDir, expectedID, pubFlag, idFlag string) (posta.PublicIdentity, int, string) {
	pub := strings.TrimSpace(pubPath)
	pins := strings.TrimSpace(pinsDir)
	idVal := strings.TrimSpace(expectedID)
	if pub != "" && idVal != "" {
		return posta.PublicIdentity{}, 2, fmt.Sprintf("%s cannot be combined with %s", pubFlag, idFlag)
	}
	if pub != "" {
		id, err := posta.LoadPublicIdentity(pub)
		if err != nil {
			return posta.PublicIdentity{}, 1, fmt.Sprintf("load %s public identity: %v", role, err)
		}
		return id, 0, ""
	}
	if pins == "" || idVal == "" {
		return posta.PublicIdentity{}, 2, fmt.Sprintf("provide either %s or both --pins and %s for %s verification", pubFlag, idFlag, role)
	}
	store, err := posta.OpenPinStore(pins)
	if err != nil {
		return posta.PublicIdentity{}, 1, err.Error()
	}
	id, err := store.Lookup(idVal)
	if err != nil {
		return posta.PublicIdentity{}, 1, err.Error()
	}
	return id, 0, ""
}

func emitSignedJSON(stdout io.Writer, outPath string, force bool, data []byte) error {
	if p := strings.TrimSpace(outPath); p != "" {
		if err := writeOutputFileAtomic(p, data, 0o644, force); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	if _, err := stdout.Write(data); err != nil {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func writeOutputFileAtomic(target string, data []byte, perm os.FileMode, force bool) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".posta-cli-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if force {
		if err := os.Rename(tmpPath, target); err != nil {
			return err
		}
		cleanup = false
		return nil
	}
	if err := os.Link(tmpPath, target); err != nil {
		return err
	}
	_ = os.Remove(tmpPath)
	cleanup = false
	return nil
}

func writeCompactJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}

func writePrettyJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}

func sameDestinationPath(a, b string) (bool, error) {
	canonA, err := canonicalDestinationPath(a)
	if err != nil {
		return false, err
	}
	canonB, err := canonicalDestinationPath(b)
	if err != nil {
		return false, err
	}
	if canonA == canonB {
		return true, nil
	}
	fiA, errA := os.Stat(canonA)
	fiB, errB := os.Stat(canonB)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true, nil
	}
	return false, nil
}

func canonicalDestinationPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := filepath.Clean(abs)

	const maxSymlinkHops = 40
	for hops := 0; hops < maxSymlinkHops; hops++ {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent != cur {
			resolvedParent, err := resolveExistingPrefix(parent)
			if err != nil {
				return "", err
			}
			cur = filepath.Join(resolvedParent, base)
		}

		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return cur, nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return cur, nil
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		cur = filepath.Clean(target)
	}
	return "", fmt.Errorf("too many symlink hops resolving %q", p)
}

func resolveExistingPrefix(abs string) (string, error) {
	cur := filepath.Clean(abs)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
