# OmniMem (work + personal)

Two isolated [OmniMem](https://github.com/richarvey/OmniMem) memory servers. They share the manifests in
`base/` and nothing else: each has its own PVC, SQLite database, model cache, token and certificate.

- work: `https://omnimem-work.d90.name/mcp`, Secret `omnimem-work-secret`, PVC `omnimem-data-work`
- personal: `https://omnimem-personal.d90.name/mcp`, Secret `omnimem-personal-secret`, PVC `omnimem-data-personal`

The hostnames resolve only on the home network. `/mcp` needs the bearer token, `/healthz` is open, and the
`/admin` panel is turned off.

## Connect Claude Code

The token is read straight from the cluster, so it never appears on screen or in shell history. Claude Code
does save it in plain text in its own config file (mode 0600).

Work account (default config; `env -u` guards against running this from a personal session):

```sh
env -u CLAUDE_CONFIG_DIR claude mcp add --transport http --scope user omnimem \
  https://omnimem-work.d90.name/mcp \
  --header "Authorization: Bearer $(kubectl --context admin@my-cluster -n default get secret omnimem-work-secret -o jsonpath='{.data.MCP_AUTH_TOKEN}' | base64 -d)"
```

Personal account:

```sh
CLAUDE_CONFIG_DIR="$HOME/.claude-personal" claude mcp add --transport http --scope user omnimem \
  https://omnimem-personal.d90.name/mcp \
  --header "Authorization: Bearer $(kubectl --context admin@my-cluster -n default get secret omnimem-personal-secret -o jsonpath='{.data.MCP_AUTH_TOKEN}' | base64 -d)"
```

Check with `claude mcp list` under the same config dir, then restart open Claude Code sessions.

## Operations

- **Never run more than one pod per instance.** SQLite runs in WAL mode on NFS, which is only safe with a
  single client. Keep `replicas: 1` and `Recreate`. If a node hangs, make sure it is really off before
  force-deleting its pod.
- **Back up** with an export, not by copying the live database file (repeat for `omnimem-personal`):
  `kubectl --context admin@my-cluster -n default exec deploy/omnimem-work -- omnimem export /data/backups/omnimem-$(date +%Y%m%d).json`
- **Upgrade:** export both instances first. Releases can migrate the store so that older versions can't open
  it, so Renovate never automerges this image.
- **Rotate a token:** replace the value in `secret-<instance>.yaml`, encrypt with SOPS, merge, run
  `kubectl rollout restart` on the Deployment, then `claude mcp remove` and add it again.
- **Removal:** the PVCs are excluded from Flux pruning; delete them by hand if you want the data gone.
