# demo-a-reader: least-privilege Vault policy

A deployment job needs to read one secret, `secret/demo-a`, from Vault. The policy it inherited allowed much more. This repo has the fixed policy (`demo-a-reader.hcl`), a script that runs all the checks (`check-permissions.sh`), and the output of one run (`evidence.txt`, with no tokens and no secret values).

## The problem

The inherited policy was:

```hcl
path "secret/data/*" {
  capabilities = ["read", "update"]
}
```

The `*` matches every secret in the mount. So the job could read every secret, including other apps' secrets like demo-b, and overwrite any secret that already exists. It couldn't create new secrets, because that needs the `create` capability. But the job only needs to read demo-a, so this is far too much access.

## The fix

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

One path, read only. Everything else is denied by default.

The path uses `secret/data/` because `secret/` is a KV version 2 engine. The command `vault kv get -mount=secret demo-a` actually calls the API path `secret/data/demo-a`, so the policy must match that path. A policy on `secret/demo-a` would match nothing.

## How to run it

Install Vault from https://developer.hashicorp.com/vault/install. In a first terminal, start a fresh test server and copy the Root Token it prints:

```bash
vault server -dev
```

In a second terminal, in this folder:

```bash
export VAULT_ADDR=http://127.0.0.1:8200
export ROOT_TOKEN=paste-the-root-token-here
./check-permissions.sh | tee evidence.txt
```

To run it again, restart the server first (Ctrl+C, then `vault server -dev`), because the first checks need demo-a and demo-b to not exist yet.

## What the script checks

The root token is only used for setup. Every check uses a token created with `vault token create -policy=demo-a-reader -no-default-policy`, and the script first confirms that this token has only the `demo-a-reader` policy.

With that token, creating demo-a and demo-b before they exist is denied. After root creates both with dummy values, reading demo-a is allowed, while reading demo-b and writing to either secret are denied. Listing, reading, creating, updating and deleting ACL policies are all denied too.

A denial only counts if Vault answers HTTP 403 or "permission denied". Any other result fails the run. The script prints only policy names and status codes, never a token or a secret.

## Tested with

Vault v2.2.2 on Windows 11, using Git Bash.

## Limitations

The test server keeps everything in memory, uses no TLS, and loses all data when stopped. In real use, the job would log in with an auth method like AppRole and get a short-lived token, instead of a token made by root. And because the token has no `default` policy, it can't look itself up, which is expected for this test.
