package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("demo exit code = %d, stderr = %s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on demo success, got %q", stderr.String())
	}
	validateDemoJSON(t, stdout.Bytes())

	// Also verify via actual `go run . demo` subprocess with no flags.
	cmd := exec.Command("go", "run", ".", "demo")
	var subOut, subErr bytes.Buffer
	cmd.Stdout = &subOut
	cmd.Stderr = &subErr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go run . demo failed: %v (stderr=%s)", err, subErr.String())
	}
	validateDemoJSON(t, subOut.Bytes())
}

func validateDemoJSON(t *testing.T, raw []byte) {
	t.Helper()
	text := string(raw)
	if strings.Contains(text, "ed25519_seed") || strings.Contains(text, "x25519_private") {
		t.Fatalf("demo output leaked private key fields")
	}

	// Ensure stdout contains strictly one JSON object and no trailing data.
	dec := json.NewDecoder(bytes.NewReader(raw))
	var rep agentReport
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("decode demo JSON: %v (raw=%q)", err, text)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("expected exactly one JSON object on stdout, found trailing data")
	}

	if rep.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", rep.Schema)
	}
	if rep.Project != "posta" {
		t.Fatalf("project = %q, want posta", rep.Project)
	}
	if rep.Status != "ok" {
		t.Fatalf("status = %q, want ok", rep.Status)
	}
	if strings.TrimSpace(rep.Summary) == "" {
		t.Fatalf("expected non-empty summary")
	}
	for _, flagKey := range []string{
		"duplicate_rejected",
		"wrong_recipient_rejected",
		"tamper_rejected",
		"replay_rejected",
		"expiry_rejected",
	} {
		v, ok := rep.Result[flagKey].(bool)
		if !ok || !v {
			t.Fatalf("result[%q] = %#v, want true", flagKey, rep.Result[flagKey])
		}
	}
	if tc, ok := rep.Result["transcript_capture"].(bool); !ok || tc {
		t.Fatalf("result[transcript_capture] = %#v, want false", rep.Result["transcript_capture"])
	}
}

func TestCLIEndToEndWorkflowAndFailureExits(t *testing.T) {
	dir := t.TempDir()
	pinsDir := filepath.Join(dir, "pins")
	mbDir := filepath.Join(dir, "mailbox")

	alicePriv := filepath.Join(dir, "alice.priv.json")
	alicePub := filepath.Join(dir, "alice.pub.json")
	bobPriv := filepath.Join(dir, "bob.priv.json")
	bobPub := filepath.Join(dir, "bob.pub.json")
	malloryPriv := filepath.Join(dir, "mallory.priv.json")
	malloryPub := filepath.Join(dir, "mallory.pub.json")

	mustRun := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%s", args, code, errBuf.String())
		}
		return out.String()
	}

	mustFail := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != wantCode {
			t.Fatalf("run(%v) exit=%d, want %d (stdout=%s stderr=%s)", args, code, wantCode, out.String(), errBuf.String())
		}
		return errBuf.String()
	}

	// 1. Keygen for alice, bob, mallory.
	mustRun("keygen", "--id", "alice", "--private", alicePriv, "--public", alicePub)
	mustRun("keygen", "--id", "bob", "--private", bobPriv, "--public", bobPub)
	mustRun("keygen", "--id", "mallory", "--private", malloryPriv, "--public", malloryPub)

	// No-overwrite keygen fails cleanly.
	mustFail(1, "keygen", "--id", "alice", "--private", alicePriv, "--public", alicePub)

	// 2. Pin public identities separately.
	mustRun("pin", "--pins", pinsDir, "--public", alicePub)
	mustRun("pin", "--pins", pinsDir, "--public", bobPub)

	// Conflicting pin for alice fails.
	imposterPriv := filepath.Join(dir, "imposter.priv.json")
	imposterPub := filepath.Join(dir, "imposter.pub.json")
	mustRun("keygen", "--id", "alice", "--private", imposterPriv, "--public", imposterPub)
	mustFail(1, "pin", "--pins", pinsDir, "--public", imposterPub)

	// 3. Deposit structured invitation using pinned recipient.
	depOut := mustRun(
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--envelope-id", "env-cli-001",
		"--work-ref", "nexum:task/audit-10",
		"--action", "audit",
		"--summary", "Audit local posta store-and-forward encryption",
		"--scope", "envelope.go,mailbox.go",
		"--digest", "spec=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"--constraint", "priority=high",
		"--ttl", "30m",
	)
	if !strings.Contains(depOut, `"envelope_id": "env-cli-001"`) {
		t.Fatalf("unexpected deposit output: %s", depOut)
	}

	// Duplicate deposit with same envelope ID fails cleanly.
	mustFail(1,
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--recipient-pub", bobPub,
		"--envelope-id", "env-cli-001",
		"--work-ref", "nexum:task/audit-10",
		"--action", "audit",
		"--summary", "Duplicate attempt",
	)

	// Transcript constraint rejected via CLI.
	mustFail(1,
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--recipient-pub", bobPub,
		"--work-ref", "nexum:task/audit-11",
		"--action", "audit",
		"--summary", "Bad constraint",
		"--constraint", "chat_history=hello",
	)

	// 4. List mailbox shows 1 unopened envelope.
	listOut := mustRun("list", "--mailbox", mbDir)
	if !strings.Contains(listOut, `"opened": false`) || !strings.Contains(listOut, `"count": 1`) {
		t.Fatalf("unexpected list output before open: %s", listOut)
	}

	// 5. Wrong recipient fails cleanly.
	errText := mustFail(1,
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-cli-001",
		"--recipient-key", malloryPriv,
		"--pins", pinsDir,
	)
	if !strings.Contains(errText, "wrong recipient") {
		t.Fatalf("expected wrong recipient error, got %q", errText)
	}

	// 6. Legitimate recipient opens cleanly using pinned sender store.
	openOut := mustRun(
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-cli-001",
		"--recipient-key", bobPriv,
		"--pins", pinsDir,
	)
	if !strings.Contains(openOut, `"work_ref": "nexum:task/audit-10"`) || !strings.Contains(openOut, `"action": "audit"`) {
		t.Fatalf("unexpected open output: %s", openOut)
	}

	// 7. Reopening/replaying the same envelope fails cleanly.
	replayErr := mustFail(1,
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-cli-001",
		"--recipient-key", bobPriv,
		"--sender-pub", alicePub,
	)
	if !strings.Contains(replayErr, "replay suppressed") {
		t.Fatalf("expected replay suppressed error, got %q", replayErr)
	}

	// 8. List mailbox now reflects opened: true.
	listAfter := mustRun("list", "--mailbox", mbDir)
	if !strings.Contains(listAfter, `"opened": true`) {
		t.Fatalf("expected opened: true after open, got %s", listAfter)
	}

	// 9. Usage errors exit with code 2.
	mustFail(2)
	mustFail(2, "unknown-subcmd")
	mustFail(2, "demo", "extra-arg")
	mustFail(2, "open", "--mailbox", mbDir)
}

func TestCLIMutuallyExclusiveRecipientAndSenderModes(t *testing.T) {
	dir := t.TempDir()
	pinsDir := filepath.Join(dir, "pins")
	mbDir := filepath.Join(dir, "mailbox")

	alicePriv := filepath.Join(dir, "alice.priv.json")
	alicePub := filepath.Join(dir, "alice.pub.json")
	bobPriv := filepath.Join(dir, "bob.priv.json")
	bobPub := filepath.Join(dir, "bob.pub.json")
	malloryPriv := filepath.Join(dir, "mallory.priv.json")
	malloryPub := filepath.Join(dir, "mallory.pub.json")

	mustRun := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%s", args, code, errBuf.String())
		}
		return out.String()
	}

	mustFail := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != wantCode {
			t.Fatalf("run(%v) exit=%d, want %d (stdout=%s stderr=%s)", args, code, wantCode, out.String(), errBuf.String())
		}
		return errBuf.String()
	}

	mustRun("keygen", "--id", "alice", "--private", alicePriv, "--public", alicePub)
	mustRun("keygen", "--id", "bob", "--private", bobPriv, "--public", bobPub)
	mustRun("keygen", "--id", "mallory", "--private", malloryPriv, "--public", malloryPub)
	mustRun("pin", "--pins", pinsDir, "--public", alicePub)
	mustRun("pin", "--pins", pinsDir, "--public", bobPub)

	// Deposit with conflicting or partial recipient modes must exit 2 and leave mailbox untouched/empty.
	ambiguousDepositCases := []struct {
		name string
		args []string
	}{
		{
			name: "pub + pins + id",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--recipient-pub", malloryPub, "--pins", pinsDir, "--recipient-id", "bob",
				"--work-ref", "nexum:task/ambig-1", "--action", "review", "--summary", "Ambiguous recipient",
			},
		},
		{
			name: "pub + pins without id",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--recipient-pub", malloryPub, "--pins", pinsDir,
				"--work-ref", "nexum:task/ambig-2", "--action", "review", "--summary", "Partial conflict",
			},
		},
		{
			name: "pub + id without pins",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--recipient-pub", malloryPub, "--recipient-id", "bob",
				"--work-ref", "nexum:task/ambig-3", "--action", "review", "--summary", "Partial conflict",
			},
		},
		{
			name: "pins without id",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--pins", pinsDir,
				"--work-ref", "nexum:task/ambig-4", "--action", "review", "--summary", "Missing recipient id",
			},
		},
		{
			name: "id without pins",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--recipient-id", "bob",
				"--work-ref", "nexum:task/ambig-5", "--action", "review", "--summary", "Missing pins dir",
			},
		},
		{
			name: "neither recipient mode",
			args: []string{
				"deposit", "--mailbox", mbDir, "--sender-key", alicePriv,
				"--work-ref", "nexum:task/ambig-6", "--action", "review", "--summary", "No recipient",
			},
		},
	}

	for _, tc := range ambiguousDepositCases {
		t.Run("deposit/"+tc.name, func(t *testing.T) {
			mustFail(2, tc.args...)
			// Mailbox directory must not even have been created or populated.
			if _, err := os.Stat(mbDir); !os.IsNotExist(err) {
				t.Fatalf("mailbox dir %s should not exist after rejected deposit (%v)", mbDir, err)
			}
		})
	}

	// Verify inbox is empty when mailbox is initialized, then deposit one valid envelope.
	listEmpty := mustRun("list", "--mailbox", mbDir)
	if !strings.Contains(listEmpty, `"count": 0`) {
		t.Fatalf("expected empty inbox after rejected deposits, got %s", listEmpty)
	}
	mustRun(
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--envelope-id", "env-mutex-001",
		"--work-ref", "nexum:task/mutex-check",
		"--action", "verify",
		"--summary", "Verify mutually exclusive sender modes on open",
	)

	// Open with BOTH --sender-pub and --pins must exit 2 without opening or consuming replay state.
	mustFail(2,
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-mutex-001",
		"--recipient-key", bobPriv,
		"--sender-pub", malloryPub,
		"--pins", pinsDir,
	)

	// Open with NEITHER --sender-pub nor --pins must exit 2.
	mustFail(2,
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-mutex-001",
		"--recipient-key", bobPriv,
	)

	// Legitimate open with --pins alone must still succeed cleanly.
	openOut := mustRun(
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-mutex-001",
		"--recipient-key", bobPriv,
		"--pins", pinsDir,
	)
	if !strings.Contains(openOut, `"work_ref": "nexum:task/mutex-check"`) {
		t.Fatalf("unexpected open output after rejected ambiguous opens: %s", openOut)
	}
}

func TestCLIKeygenRejectsIdenticalOrAliasedDestinations(t *testing.T) {
	mustFail := func(t *testing.T, wantCode int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != wantCode {
			t.Fatalf("run(%v) exit=%d, want %d (stdout=%s stderr=%s)", args, code, wantCode, out.String(), errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on rejected keygen, got %q", out.String())
		}
		return errBuf.String()
	}

	t.Run("identical path with --force writes nothing", func(t *testing.T) {
		dir := t.TempDir()
		k := filepath.Join(dir, "k")
		mustFail(t, 2, "keygen", "--id", "x", "--private", k, "--public", k, "--force")
		if _, err := os.Stat(k); !os.IsNotExist(err) {
			t.Fatalf("destination %s must not be created on rejected keygen (err=%v)", k, err)
		}
	})

	t.Run("identical path preserves existing file with and without --force", func(t *testing.T) {
		dir := t.TempDir()
		k := filepath.Join(dir, "existing")
		sentinel := []byte("keep-me-intact\n")
		if err := os.WriteFile(k, sentinel, 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		mustFail(t, 2, "keygen", "--id", "x", "--private", k, "--public", k)
		mustFail(t, 2, "keygen", "--id", "x", "--private", k, "--public", k, "--force")
		got, err := os.ReadFile(k)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("existing file mutated: got %q, want %q", got, sentinel)
		}
	})

	t.Run("lexically aliased path via dotdot", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatalf("mkdir sub: %v", err)
		}
		k1 := filepath.Join(dir, "k")
		k2 := filepath.Join(sub, "..", "k")
		mustFail(t, 2, "keygen", "--id", "x", "--private", k1, "--public", k2, "--force")
		if _, err := os.Stat(k1); !os.IsNotExist(err) {
			t.Fatalf("destination %s must not be created", k1)
		}
	})

	t.Run("symlinked parent directory alias", func(t *testing.T) {
		dir := t.TempDir()
		realDir := filepath.Join(dir, "real")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		linkDir := filepath.Join(dir, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		k1 := filepath.Join(realDir, "nested", "k")
		k2 := filepath.Join(linkDir, "nested", "k")
		mustFail(t, 2, "keygen", "--id", "x", "--private", k1, "--public", k2, "--force")
		if _, err := os.Stat(k1); !os.IsNotExist(err) {
			t.Fatalf("destination %s must not be created", k1)
		}
	})

	t.Run("dangling symlink target alias", func(t *testing.T) {
		dir := t.TempDir()
		k := filepath.Join(dir, "k")
		sym := filepath.Join(dir, "k-link")
		if err := os.Symlink("k", sym); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		mustFail(t, 2, "keygen", "--id", "x", "--private", k, "--public", sym, "--force")
		if _, err := os.Stat(k); !os.IsNotExist(err) {
			t.Fatalf("destination %s must not be created", k)
		}
	})

	t.Run("hard-linked existing file alias", func(t *testing.T) {
		dir := t.TempDir()
		a := filepath.Join(dir, "a")
		b := filepath.Join(dir, "b")
		sentinel := []byte("hardlink-sentinel\n")
		if err := os.WriteFile(a, sentinel, 0o600); err != nil {
			t.Fatalf("write a: %v", err)
		}
		if err := os.Link(a, b); err != nil {
			t.Skipf("hard link unsupported: %v", err)
		}
		mustFail(t, 2, "keygen", "--id", "x", "--private", a, "--public", b, "--force")
		got, err := os.ReadFile(a)
		if err != nil {
			t.Fatalf("read a: %v", err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("hard-linked file mutated: got %q, want %q", got, sentinel)
		}
	})
}

func TestCLIStage1VerifyProfileDescriptorAndReceipt(t *testing.T) {
	dir := t.TempDir()
	pinsDir := filepath.Join(dir, "pins")
	mbDir := filepath.Join(dir, "mailbox")

	alicePriv := filepath.Join(dir, "alice.priv.json")
	alicePub := filepath.Join(dir, "alice.pub.json")
	bobPriv := filepath.Join(dir, "bob.priv.json")
	bobPub := filepath.Join(dir, "bob.pub.json")
	dropPriv := filepath.Join(dir, "drop.priv.json")
	dropPub := filepath.Join(dir, "drop.pub.json")

	mustRun := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%s", args, code, errBuf.String())
		}
		return out.String()
	}
	mustFail := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != wantCode {
			t.Fatalf("run(%v) exit=%d, want %d (stdout=%s stderr=%s)", args, code, wantCode, out.String(), errBuf.String())
		}
		return errBuf.String()
	}

	mustRun("keygen", "--id", "alice", "--private", alicePriv, "--public", alicePub)
	mustRun("keygen", "--id", "bob", "--private", bobPriv, "--public", bobPub)
	mustRun("keygen", "--id", "drop-host", "--private", dropPriv, "--public", dropPub)
	mustRun("pin", "--pins", pinsDir, "--public", alicePub)
	mustRun("pin", "--pins", pinsDir, "--public", bobPub)
	mustRun("pin", "--pins", pinsDir, "--public", dropPub)

	// 1. Profiled deposit succeeds; unknown profile version rejected cleanly.
	mustFail(1,
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--work-ref", "posta:contact/bob",
		"--action", "review",
		"--summary", "Unknown profile must fail",
		"--profile", "contact.v99",
	)
	mustFail(2,
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--work-ref", "posta:contact/bob",
		"--action", "review",
		"--summary", "Conflicting profile flags",
		"--profile", "contact.v1",
		"--constraint", "profile=recheck.v1",
	)

	mustRun(
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--envelope-id", "env-stage1-001",
		"--work-ref", "posta:contact/bob",
		"--action", "review",
		"--summary", "Stage 1 profiled contact invitation",
		"--profile", "contact.v1",
		"--constraint", "contact=bob",
		"--constraint", "purpose=Coordinate offline verification",
		"--ttl", "30m",
	)
	envFile := filepath.Join(mbDir, "inbox", "env-stage1-001.posta.json")

	// 2. Public verify works via both mailbox and file without mutating replay state.
	verifyOut := mustRun(
		"verify",
		"--mailbox", mbDir,
		"--envelope", "env-stage1-001",
		"--pins", pinsDir,
		"--recipient-id", "bob",
	)
	if !strings.Contains(verifyOut, `"verified": true`) {
		t.Fatalf("unexpected verify output: %s", verifyOut)
	}
	verifyMixedOut := mustRun(
		"verify",
		"--envelope-file", envFile,
		"--sender-pub", alicePub,
		"--pins", pinsDir,
		"--recipient-id", "bob",
	)
	if !strings.Contains(verifyMixedOut, `"verified": true`) {
		t.Fatalf("unexpected mixed verify output: %s", verifyMixedOut)
	}
	listBefore := mustRun("list", "--mailbox", mbDir)
	if !strings.Contains(listBefore, `"opened": false`) {
		t.Fatalf("verify mutated opened state: %s", listBefore)
	}

	// Wrong recipient fails verify.
	mustFail(1,
		"verify",
		"--envelope-file", envFile,
		"--pins", pinsDir,
		"--recipient-id", "drop-host",
	)
	mustFail(2,
		"verify",
		"--envelope-file", envFile,
		"--mailbox", mbDir,
		"--envelope", "env-stage1-001",
		"--pins", pinsDir,
		"--recipient-id", "bob",
	)

	// 3. Descriptor create + verify (with exact serialized file check).
	descPath := filepath.Join(dir, "env.desc.json")
	mustRun(
		"descriptor", "create",
		"--envelope-file", envFile,
		"--sender-key", alicePriv,
		"--out", descPath,
	)
	// No-overwrite unless --force.
	mustFail(1,
		"descriptor", "create",
		"--envelope-file", envFile,
		"--sender-key", alicePriv,
		"--out", descPath,
	)
	descVerifyOut := mustRun(
		"descriptor", "verify",
		"--descriptor", descPath,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--envelope-file", envFile,
	)
	if !strings.Contains(descVerifyOut, `"bytes_verified": true`) {
		t.Fatalf("unexpected descriptor verify output: %s", descVerifyOut)
	}
	// Exceeding max-bytes fails verification.
	mustFail(1,
		"descriptor", "verify",
		"--descriptor", descPath,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--max-bytes", "10",
	)

	// 4. Receipt create + verify for both staged_drop_host and deposited_recipient.
	dropRcptPath := filepath.Join(dir, "drop.receipt.json")
	mustRun(
		"receipt", "create",
		"--envelope-file", envFile,
		"--signer-key", dropPriv,
		"--stage", "staged_drop_host",
		"--out", dropRcptPath,
	)
	dropVerifyOut := mustRun(
		"receipt", "verify",
		"--receipt", dropRcptPath,
		"--pins", pinsDir,
		"--sender-id", "alice",
		"--recipient-id", "bob",
		"--envelope-file", envFile,
	)
	if !strings.Contains(dropVerifyOut, `"envelope_matched": true`) || !strings.Contains(dropVerifyOut, `"stage": "staged_drop_host"`) {
		t.Fatalf("unexpected drop receipt verify output: %s", dropVerifyOut)
	}

	// Drop host cannot issue deposited_recipient receipt.
	mustFail(1,
		"receipt", "create",
		"--envelope-file", envFile,
		"--signer-key", dropPriv,
		"--stage", "deposited_recipient",
	)

	bobRcptPath := filepath.Join(dir, "bob.receipt.json")
	mustRun(
		"receipt", "create",
		"--mailbox", mbDir,
		"--envelope", "env-stage1-001",
		"--signer-key", bobPriv,
		"--stage", "deposited_recipient",
		"--out", bobRcptPath,
	)
	bobVerifyOut := mustRun(
		"receipt", "verify",
		"--receipt", bobRcptPath,
		"--pins", pinsDir,
		"--sender-id", "alice",
		"--recipient-id", "bob",
		"--envelope-file", envFile,
	)
	if !strings.Contains(bobVerifyOut, `"stage": "deposited_recipient"`) {
		t.Fatalf("unexpected bob receipt verify output: %s", bobVerifyOut)
	}

	// 5. Open with --require-profile succeeds on profiled envelope; unprofiled still opens without --require-profile.
	openOut := mustRun(
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-stage1-001",
		"--recipient-key", bobPriv,
		"--pins", pinsDir,
		"--require-profile",
	)
	if !strings.Contains(openOut, `"profile": "contact.v1"`) {
		t.Fatalf("unexpected profiled open output: %s", openOut)
	}

	// Unprofiled v1 invitation remains readable when --require-profile is omitted, rejected when --require-profile is set.
	mustRun(
		"deposit",
		"--mailbox", mbDir,
		"--sender-key", alicePriv,
		"--pins", pinsDir,
		"--recipient-id", "bob",
		"--envelope-id", "env-unprofiled-002",
		"--work-ref", "nexum:task/legacy-check",
		"--action", "review",
		"--summary", "Legacy unprofiled invitation",
	)
	mustFail(1,
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-unprofiled-002",
		"--recipient-key", bobPriv,
		"--pins", pinsDir,
		"--require-profile",
	)
	// Rejected --require-profile did NOT consume replay state, so manual open succeeds!
	legacyOpenOut := mustRun(
		"open",
		"--mailbox", mbDir,
		"--envelope", "env-unprofiled-002",
		"--recipient-key", bobPriv,
		"--pins", pinsDir,
	)
	if !strings.Contains(legacyOpenOut, `"work_ref": "nexum:task/legacy-check"`) {
		t.Fatalf("unexpected legacy open output: %s", legacyOpenOut)
	}
}
