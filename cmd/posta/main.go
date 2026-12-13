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
	fmt.Fprintln(w, "  list     List sealed envelope metadata in a local mailbox without decrypting")
	fmt.Fprintln(w, "  open     Verify pinned sender, decrypt for recipient, and enforce replay suppression")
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

	inv := posta.Invitation{
		Schema:          posta.InvitationSchema,
		InvitationID:    invitationID,
		WorkRef:         *workRef,
		Action:          *action,
		Scope:           scope,
		Summary:         *summary,
		ArtifactDigests: map[string]string(digests),
		ReplyMailbox:    *replyMailbox,
		Constraints:     map[string]string(constraints),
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

	var opened *posta.OpenedInvitation
	if pubMode {
		loadedSenderPub, err := posta.LoadPublicIdentity(senderPub)
		if err != nil {
			fmt.Fprintf(stderr, "posta open: load sender public identity: %v\n", err)
			return 1
		}
		opened, err = mb.Open(*envelopeID, recipientPriv, loadedSenderPub, posta.OpenOptions{})
		if err != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", err)
			return 1
		}
	} else {
		pins, err := posta.OpenPinStore(pinsPath)
		if err != nil {
			fmt.Fprintf(stderr, "posta open: %v\n", err)
			return 1
		}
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
