# demo-a-reader: least-privilege policy for the demo-a deployment job.
#
# The job only needs to read the current demo-a credentials.
# On the KV v2 engine mounted at secret/, `vault kv get -mount=secret demo-a`
# reads the API path secret/data/demo-a, so that is the only path granted.
# No wildcard, no create/update/delete/list, no metadata access.

path "secret/data/demo-a" {
  capabilities = ["read"]
}
