# Try Posta locally

Hold a structured work invitation in a local mailbox, encrypted to one recipient, signed by the sender and opened once.

- Source: https://github.com/WillBeebe/posta
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)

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
