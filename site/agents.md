# Try Posta locally

Hold a structured work invitation in a local mailbox, encrypted to one recipient, signed by the sender and opened once.

- Source: https://github.com/WillBeebe/posta
- Collection: https://catena.fyi (Catena, a distributed cognitive architecture for verifiable multi-agent cooperation)
- Status: Core companion, in pilot. A local rehearsal passes. A pilot with two independent owners has not been done.

## Choose a path

- **Try it here:** the original mailbox below. It works offline in one local directory, pins each key once and has no key changes or revocation. It is kept compatible for existing users.
- **Use it with other operators:** the managed inbox in Nectere, which is off by default. It adds key changes, revocation, receipts, SSH and file delivery, and an inbox where the operator decides. Follow https://github.com/WillBeebe/nectere/blob/main/docs/POSTA.md

Never point both at the same directory.

## Get Posta

Use Git and Go 1.26 or newer. Posta uses only the standard library and runs offline.

```sh
git clone https://github.com/WillBeebe/posta.git
cd posta
```

## Run the demo

The demo runs an isolated end-to-end self-test in a temporary directory and prints one `agent-report/v1` object.

```sh
go run ./cmd/posta demo
```

## Send an invitation

With test identities for Alice and Bob generated and pinned, seal and deposit a work invitation that expires in 30 minutes.

This step needs test identities for Alice and Bob. Create and pin them first: https://github.com/WillBeebe/posta#2-local-mailbox-cli-workflow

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

## Limits

Never publish private keys. Pin sender identities out of band before opening an envelope.

An invitation is a request from someone else. Opening one gives no permission to run, fetch, pay for or connect to anything. In a managed inbox only the human operator opens and decides; agents must not do it for them.
