# Receipt signing keys: storage, rotation, revocation (0.12.0)

> Part of the [AcePaste Ingress](../README.md) documentation.

## Create a key

```bash
ingress --keygen                      # or --key-dir=DIR; INGRESS_KEY_DIR also sets the folder
# kid          291569f337e7aa5e
# fingerprint  sha256:...
# private key  ~/.acepaste-ingress/keys/signing-291569f337e7aa5e.key  (0600)
# public key   ~/.acepaste-ingress/keys/signing-291569f337e7aa5e.pub
# keyring      ~/.acepaste-ingress/keys/keyring.json  (active kid 291569f337e7aa5e)
export INGRESS_SIGNING_PRIVATE_KEY_FILE=~/.acepaste-ingress/keys/signing-291569f337e7aa5e.key
```

The folder is created 0700 and the private key 0600. The private key is never printed unless you pass
`--print-private`. The kid is the 0.11.1 format (the first 16 hex characters of sha256 over the SPKI DER public key),
so receipts signed before 0.12 still verify.

## What is checked when a key is loaded

- The file must be readable and writable by you only (mode 0600), owned by you, and not in a world-writable folder
  without the sticky bit. Otherwise the CLI, the MCP server and the HTTP service refuse to start, and say how to fix
  it. `--allow-loose-key-perms` or `INGRESS_ALLOW_LOOSE_KEY_PERMS=1` accepts the risk explicitly, with a warning.
  On Windows the mode is not checked, and a warning says so.
- A key passed as PEM in `INGRESS_SIGNING_PRIVATE_KEY` works but warns: environment variables are visible to other
  processes and crash reports.
- The key must be ECDSA P-256. With `INGRESS_KEYRING` set, its kid must be the keyring's active kid and not revoked.
- Error messages never contain key material.

## Keyring

```json
{
  "active": "291569f337e7aa5e",
  "keys": [
    { "kid": "1a2b3c4d5e6f7a8b", "public_key_pem": "-----BEGIN PUBLIC KEY-----...", "not_before": "2026-11-01T00:00:00Z", "not_after": "2026-12-05T00:00:00Z" },
    { "kid": "291569f337e7aa5e", "public_key_pem": "-----BEGIN PUBLIC KEY-----...", "not_before": "2026-12-05T00:00:00Z" }
  ],
  "revoked": []
}
```

- **Rotate:** run `ingress --keygen` again. The new key is added and becomes active; set `not_after` on the old entry
  and point `INGRESS_SIGNING_PRIVATE_KEY_FILE` at the new file.
- **Revoke:** add the kid to `revoked` (or set `"revoked": true` on its entry). Receipts signed by it are rejected.
- A keyring entry whose `kid` does not match its public key is refused.

## Verify against a keyring

```bash
ingress --verify --keyring=keyring.json < receipt.json
ingress --verify-chain --keyring=keyring.json < receipts.jsonl
```

Each receipt is checked against the key its `keyId` names, and that key must have been valid at the receipt's
`issuedAt`: `keyStatus` is `valid`, `unknown_kid`, `revoked`, `not_yet_valid` or `expired`. A receipt with no
`keyId` (very old receipts) verifies only against a key you name explicitly with `--legacy-key=old.pem`, reported
as `legacy_key_verified`. HMAC receipts are checked with `INGRESS_SIGNING_KEY` as before.

Not done in 0.12.0: moving signing into a separate helper process so parsers never hold the key.
