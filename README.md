<p align="center">
  <img src="site/logo.svg" width="72" height="72" alt="Posta" />
</p>

<h1 align="center">Posta</h1>

<p align="center">
  <strong>Leave a sealed invitation. Keep no transcript.</strong><br />
  Hold a structured work invitation in a local mailbox, encrypted to one recipient, signed by the sender and opened once.
</p>

<p align="center">
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart-offline">Quickstart</a> ·
  <a href="#experimental-limits">Limits</a> ·
  <a href="https://catena.fyi/atlas.html#Posta">Core companion · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

**Core companion, in pilot.** Posta is the asynchronous invitation part of [Catena](https://catena.fyi/). [Nectere](https://github.com/WillBeebe/nectere/blob/main/docs/POSTA.md) uses it as an optional inbox that is off by default. So far it has passed a local rehearsal; a [pilot with two independent owners](https://github.com/WillBeebe/catena/blob/main/qualification/POSTA_PILOT.md) has not been done.

Posta has two parts. Pick one, and never point both at the same directory.

| | Original mailbox | Managed use |
| --- | --- | --- |
| For | Local demos and existing users, such as the [Instantia replay drill](https://github.com/WillBeebe/instantia/tree/main/admission) | Services such as Nectere |
| API | `Mailbox`, `PinStore`, `Seal`, `Open` | `keyring`, `Verify`, stateless `Open`, workflow profiles, transfer descriptors and deposit receipts |
| Keys | Pinned once. No change or revocation | Key history, confirmed key changes, revocation and freshness checks |
| Storage | One local directory | Owned by the calling service |
| Support | Kept compatible: same API, same v1 envelope, fixes only | New work happens here |

Both use the same v1 envelope. Old pins can be imported into a keyring once, after a dry run that shows each fingerprint. The original pin files are not changed.

`posta` is an experimental Go 1.26 module and CLI for **opt-in store-and-forward delivery of structured work invitations**. It is independent of Comlink, which carries live calls.

It uses only the Go standard library (`crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`) with zero external dependencies and runs completely offline.

## Design Properties

- **Authenticated Encryption + Sender Signature (Encrypt-then-Sign):**
  - Ephemeral X25519 key agreement per envelope (`crypto/ecdh`).
  - HKDF-SHA256 (`crypto/hkdf`) with a fresh 32-byte random salt and domain-separated `info` committing to canonical envelope metadata.
  - AES-256-GCM (`crypto/aes`, `crypto/cipher`) with a fresh 12-byte random nonce per envelope and canonical Associated Data (AAD).
  - Ed25519 sender signature (`crypto/ed25519`) over canonical metadata, nonce, and ciphertext, verified **before** decryption against a **separately pinned** sender `PublicIdentity`.
- **Metadata & Expiry Binding:**
  - `version`, `cipher_suite`, `envelope_id`, `sender_id`, `sender_fingerprint`, `recipient_id`, `recipient_fingerprint`, `ephemeral_x25519_pub`, `hkdf_salt`, `created_at`, `expires_at`, and `content_type` are cryptographically bound in both AEAD AAD and the Ed25519 signature.
- **Opt-In Local Mailbox & Atomic No-Overwrite:**
  - Envelopes are staged to a temp file, `fsync`'d, and published via `os.Link` into `<mailbox>/inbox/<envelope_id>.posta.json`. Existing envelopes are never overwritten (`ErrAlreadyExists`).
- **Persistent Replay Suppression Across Reopens:**
  - Successful `Open` atomically writes `<mailbox>/replay/id-<envelope_id>.seen` and `sha-<digest>.seen` markers containing only envelope ID, SHA-256 digest, and timestamps (never plaintext payloads).
  - Failed opens (wrong recipient, tamper, invalid signature, expiry) do **not** write replay markers, preventing attackers from poisoning legitimate delivery.
- **No Transcript Capture:**
  - Payload decoding uses `DisallowUnknownFields`, rejects multi-line summaries and transcript-like constraint keys (`transcript`, `chat_history`, `conversation`, `messages`, `speech`, etc.), and enforces a 16 KiB payload cap.

## Quickstart (Offline)

### 1. Offline Legatus Demo

Runs an isolated end-to-end self-test in a temporary directory and prints exactly one `agent-report/v1` JSON object to stdout:

```sh
go run ./cmd/posta demo
```

### 2. Local Mailbox CLI Workflow

Generate test identities (keep private key files strictly local; **never commit or publish private keys**):

```sh
WORK="$(mktemp -d)"

go run ./cmd/posta keygen --id alice --private "$WORK/alice.priv.json" --public "$WORK/alice.pub.json"
go run ./cmd/posta keygen --id bob   --private "$WORK/bob.priv.json"   --public "$WORK/bob.pub.json"
```

Pin peers' public identities separately (conflicting keys for an already-pinned ID are rejected):

```sh
go run ./cmd/posta pin --pins "$WORK/pins" --public "$WORK/alice.pub.json"
go run ./cmd/posta pin --pins "$WORK/pins" --public "$WORK/bob.pub.json"
```

Seal and atomically deposit a structured work invitation from `alice` to `bob`:

```sh
go run ./cmd/posta deposit \
  --mailbox "$WORK/mailbox" \
  --sender-key "$WORK/alice.priv.json" \
  --pins "$WORK/pins" \
  --recipient-id bob \
  --envelope-id env-work-001 \
  --work-ref "nexum:task/review-1" \
  --action review \
  --summary "Review envelope metadata binding and replay suppression" \
  --scope "envelope.go,mailbox.go" \
  --ttl 30m
```

Inspect envelope metadata without decrypting:

```sh
go run ./cmd/posta list --mailbox "$WORK/mailbox"
```

Open as `bob` using separately pinned sender verification:

```sh
go run ./cmd/posta open \
  --mailbox "$WORK/mailbox" \
  --envelope env-work-001 \
  --recipient-key "$WORK/bob.priv.json" \
  --pins "$WORK/pins"
```

Re-running `open` for `env-work-001` exits non-zero with `posta: replay suppressed`. Clean up temporary test keys when finished:

```sh
rm -rf "$WORK"
```

## Library Usage

Import `github.com/WillBeebe/posta` to embed local store-and-forward invitations directly in Go services or agents:

- `GenerateIdentity`, `SavePrivateIdentity`, `LoadPrivateIdentity`, `SavePublicIdentity`, `LoadPublicIdentity`
- `OpenPinStore`, `(*PinStore).Pin`, `(*PinStore).Lookup`
- `Invitation`, `Seal`, `Open`
- `OpenMailbox`, `OpenMailboxWithClock`, `(*Mailbox).Deposit`, `(*Mailbox).DepositInvitation`, `(*Mailbox).List`, `(*Mailbox).Open`, `(*Mailbox).OpenWithPinStore`
- `Verify`, `UnmarshalEnvelopeBounded`, `DecodeProfile`, `NewTransferDescriptor`, `NewDepositReceipt`, `VerifyDepositReceipt`
- `keyring.Open`, `(*keyring.Store).PinOutOfBand`, `keyring.CreateRotationStatement`, `keyring.VerifyRotationStatement`, `(*keyring.Store).ApplyRotation`, `RevokeContact`, `MigrateFromPinStore`

## Planned Operator CLI Subcommands

Two operator workflows are already implemented in live library code and need thin CLI subcommands that call those helpers directly (do not duplicate signing, validation, or reconciliation logic in CLI wrappers):

1. **Generate a signed key-rotation statement** (`cmd/posta` and/or `dag-ctl posta`): invoke `keyring.CreateRotationStatement` and `keyring.VerifyRotationStatement` in `github.com/WillBeebe/posta/keyring` (and `(*keyring.Store).ApplyRotation` / Nectere's `(*Service).RotateContactKey` when applying a confirmed rotation) so operators can run the two-owner changed-key drill from the CLI without custom Go harnesses.
2. **Exit `review_only` mode after backup restore reconciliation** (`dag-ctl posta` in Nectere): expose a CLI subcommand calling `(*Service).CompleteBackupReconciliation(ctx, operatorID, note)` in `nectere/internal/posta/store.go` (paired with `EnterReviewOnlyMode`) after operator verification against external ledgers.

## Verification

```sh
go test ./...
go vet ./...
go run ./cmd/posta demo
```

## Operational Safety

- **Never publish private keys:** Private identity files (`*.priv.json`) are created with `0600` permissions and contain raw Ed25519 seeds and X25519 scalars. Keep them out of Git repositories, CI artifacts, logs, and public shares.
- **Pin keys out-of-band:** `posta` intentionally refuses to trust public keys embedded inside untrusted envelopes. Receivers must pin sender public identities separately before opening envelopes.

## Experimental Limits

These limits apply to the original mailbox and CLI unless noted:

1. **Local Filesystem Only:** Delivery relies on a local directory (`<mailbox>/inbox`). This module has no network transport; Nectere supplies restricted SSH, drop-host and offline-file delivery for managed use.
2. **Manual Out-of-Band Key Pinning & No Key Rotation:** `PinStore` enforces immutable pin-once binding per ID (`ErrPinConflict` on change). Use the `keyring` package for confirmed key changes and revocation. There is no PKI or trust hierarchy.
3. **No Metadata Privacy on Disk:** Envelope headers (`sender_id`, `recipient_id`, `created_at`, `expires_at`, file sizes) are stored in plaintext JSON in `inbox/`. Any process with directory read access can observe delivery metadata.
4. **Classical Cryptography Only:** Uses standard X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519. Post-quantum hybrid KEMs (e.g., ML-KEM-768 + X25519) are not yet included.
5. **Non-Repudiable Sender Signatures:** Encrypt-then-Sign with static Ed25519 keys proves sender authenticity to third parties (useful for work-invitation auditability, not deniable messaging).
6. **Single-Host Clock Dependency:** Expiry enforcement relies on local wall-clock time (or an injected test clock); skewed system clocks can reject valid envelopes or delay expiry.
7. **Unbounded Replay Ledger Growth:** Replay markers (`replay/*.seen`) are retained indefinitely and never automatically garbage-collected, even after `expires_at` passes.
8. **POSIX Hard-Link Assumption:** Atomic no-overwrite relies on `os.Link` semantics on a single local filesystem and is not designed for non-POSIX network shares (e.g., weak-consistency NFS/SMB mounts).

## Integration Roadmap (Nexum / Comlink / Nectere)

Nothing below is implemented yet in this milestone; it documents the planned integration path:

- **Nexum (`github.com/WillBeebe/nexum/v3`):**
  - Bind `posta` identities to Nexum v3 principal/public key registries so `PinStore` can verify sender keys directly from signed Nexum membership state rather than manual files.
  - Map `Invitation.WorkRef` and `ArtifactDigests` to signed Nexum `TaskLease` offers and SHA-256 `ArtifactStore` references, emitting verifiable acceptance receipts upon `Open`.
- **Comlink:**
  - Keep `posta` strictly decoupled from Comlink real-time speech channels: Comlink handles live coordination, while `posta` remains an opt-in, asynchronous, transcript-free handoff queue.
  - Future optional wake hints: emit an opaque envelope-ID notification over Comlink without carrying invitation plaintext or conversation history.
- **Nectere:**
  - Register opt-in local mailbox endpoints via `nex_workspace` so idle or cross-session agents can discover pending invitations when waking up.
  - Add bounded replay-ledger compaction (pruning expired markers safely past `expires_at + max_clock_skew`) and optional multi-host relay transport once cross-host identity pinning is standardized.

## Ecosystem

Run `go run ./cmd/posta demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

## Website

The static site for Posta lives in [site/](site/) and has no dependencies. Check it with `python3 site/build.py --check`, or run `python3 site/build.py` and serve `site/dist`. For a standalone Vercel build, set the root directory to `site`. The Catena route opens the collection entry instead.
