# Deploying the gate

A single small host runs the HTTP service. The public instance keeps the
browser sandbox off, so there is no Chromium to ship and the image is small.

## Run it (any container host)

Keep keys in files, not on the command line: a value passed with `-e NAME=value` stays in your shell history and
shows in `docker inspect` and `ps`. Give the container paths to 0600 files instead.

```bash
docker build -t acepaste-ingress .

# once: a signing key and the API keys file, both 0600, in a folder only you can read
mkdir -p secrets data && chmod 700 secrets
npx @acepaste/ingress --keygen --key-dir=secrets     # writes secrets/signing-<kid>.key (0600), prints only paths
printf '{"%s":{"name":"acme","rpm":60,"daily":5000}}\n' "$(openssl rand -hex 24)" > secrets/keys.json
chmod 600 secrets/keys.json

# ingress.env holds paths, not secrets
cat > ingress.env <<'ENV'
INGRESS_SIGNING_PRIVATE_KEY_FILE=/secrets/signing-<kid>.key
INGRESS_KEYS_FILE=/secrets/keys.json
INGRESS_RECEIPTS_FILE=/data/receipts.jsonl
ENV

docker run -p 8787:8787 --user "$(id -u):$(id -g)" \
  -v "$PWD/secrets:/secrets:ro" -v "$PWD/data:/data" \
  --env-file ingress.env acepaste-ingress
```

`--user` runs the server as you, so it can read your 0600 key files (Ingress refuses a key file it does not own).
If you must use the HMAC fallback (`INGRESS_SIGNING_KEY`) or another secret as a variable, put it in a 0600
`--env-file`, never in `-e`. On a hosted platform, use its secrets store and point the `*_FILE` variables at the
mounted files.

## Turning the browser sandbox on

For a deployment that needs the sandbox (cloaking / post-load injection), set
`INGRESS_SANDBOX=escalate`, add a Chromium install layer to the Dockerfile, and
point `INGRESS_CHROMIUM` at the binary. Keep that off the public free instance —
it is slow and is what the paid tier runs.

## Scaling the audit store

The bundled receipt store is an append-only file behind the `ReceiptStore`
interface. For real volume, implement that interface against Postgres or
ClickHouse and construct it in `server.ts`; nothing else changes.
