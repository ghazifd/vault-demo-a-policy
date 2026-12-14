# demo-a-reader: least-privilege Vault policy

A deployment job needs to read one application's credentials, `secret/demo-a`, from HashiCorp Vault. The inherited policy gave it much more than that. This folder contains the corrected policy and a script that proves what the restricted token can and cannot do.

| File | Purpose |
| --- | --- |
| `demo-a-reader.hcl` | The corrected policy |
| `check-permissions.sh` | Repeatable setup and permission checks (API and CLI) |
| `evidence.txt` | Output of one run (policy names and status codes only, no tokens, no secret values) |

## The inherited policy and why it's too broad

```hcl
path "secret/data/*" {
  capabilities = ["read", "update"]
}
```

`secret/` is a KV version 2 mount, where `secret/data/<name>` is the path that holds a secret's values. The wildcard covers every secret in the mount, not just demo-a.

**For secrets that already exist,** the policy allows:

- `read` on every secret: demo-a, demo-b and any other application's credentials stored in the mount.
- `update` on every secret: writing a new version of any of them. A compromised or buggy deployment job could replace another application's credentials.

**For secrets that don't exist yet,** writing would need the `create` capability, which this policy doesn't grant, so the job can't create new secrets. But with `read` on the whole mount, a read returns 404 for an absent secret and 200 for an existing one, so the job can also discover which secret names exist.

The job only needs to **read one secret**. The inherited policy is too broad in **scope** (every path instead of one) and in **capability** (`update` isn't needed at all).

## The corrected policy

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

- One exact path, no wildcard.
- Only `read`: no `create`, `update`, `delete`, `list` or `sudo`.
- No access to `secret/metadata/`, `secret/delete/`, `secret/destroy/` or any `sys/` path.

Reading older versions of demo-a (`?version=N`) uses the same path, so it stays allowed. The assessment doesn't require restricting that.

## CLI path vs API path

The KV v2 CLI hides the real API path:

| What you type | Request Vault receives | Path the policy must match |
| --- | --- | --- |
| `vault kv get -mount=secret demo-a` | `GET /v1/secret/data/demo-a` | `secret/data/demo-a` |
| `vault kv put -mount=secret demo-a value=dummy` | `POST /v1/secret/data/demo-a` | `secret/data/demo-a` |
| `vault kv metadata get -mount=secret demo-a` | `GET /v1/secret/metadata/demo-a` | `secret/metadata/demo-a` |

A policy written as `path "secret/demo-a"` looks right but matches nothing on a KV v2 mount, so the job would be denied. Policies must use the `data/` path.

## Setup

1. Install the Vault CLI/server (one binary) from https://developer.hashicorp.com/vault/install.
2. In terminal 1, start a fresh dev server and copy the **Root Token** it prints:
   ```bash
   vault server -dev
   ```
3. In terminal 2, in this folder:
   ```bash
   export VAULT_ADDR=http://127.0.0.1:8200
   export ROOT_TOKEN=<root token from terminal 1>
   ./check-permissions.sh | tee evidence.txt
   ```

The script exits with code 0 only if every check passes. To run it again, stop the dev server (Ctrl+C) and start a new one: the absent-secret checks need a server where demo-a and demo-b don't exist yet.

## What the script does

1. **Setup with the root token only:** prints the Vault version, checks that `secret/` is KV v2 and that both secrets are absent, installs `demo-a-reader` and a disposable `assessment-existing` policy, checks that `assessment-new` is absent.
2. **Creates the restricted token** with `vault token create -policy=demo-a-reader -no-default-policy`, keeps it in a variable only, and checks that its policies are exactly `["demo-a-reader"]`: no `default`, no `root`, no identity policy. Only the policy names are printed.
3. **Phase 1, secrets absent (restricted token):** creating demo-a and demo-b is denied.
4. **Phase 2 (root token):** seeds both secrets with dummy values.
5. **Phase 3, secrets exist (restricted token):** reading demo-a succeeds; reading demo-b, and writing to demo-a or demo-b, are denied.
6. **Phase 4, ACL administration (restricted token):** listing policies, reading `assessment-existing`, creating `assessment-new`, updating and deleting `assessment-existing` are all denied. The script then confirms with root that nothing changed.

Every check uses the restricted token. `VAULT_TOKEN` is set explicitly for each phase, so a cached root login can't run a check by accident. API checks require exactly HTTP 403 for a denial and 200 for the allowed read. CLI checks require a "permission denied" error. Any other result (an unexpected success, 400, 404, a connection error) is reported as FAIL.

## Tested with

- Vault: v2.2.2 (c56e7e670bd8c79104c27b6c10138226538a6db2), built 2026-11-11 (also printed at the top of `evidence.txt`)
- OS / shell: Windows 11, Git Bash

## Limitations of this environment

- The dev server keeps everything in memory, runs unsealed with a single key, and serves plain HTTP on 127.0.0.1 without TLS. All data is lost when it stops.
- The root token is a dev-mode convenience. In a real setup the deployment job would authenticate with an auth method (for example AppRole) and get a short-lived token. That's out of scope here.
- The restricted token has no `default` policy, so it can't look up or renew itself. That isolates the test; a real job token would usually be designed differently.
- Only the ACL decision is tested: no audit devices, storage backend, TLS or production hardening.
