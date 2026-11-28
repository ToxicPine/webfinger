# webfinger

A private WebFinger directory for people on a Tailscale network. It lets
applications look up an account such as `acct:alice@example.com` and retrieve
a JSON document containing that account's links and metadata—for example,
where to find a user's profile or a related service.

The server runs as the Tailscale Service `svc:webfinger`, reachable over HTTPS
inside your tailnet. Accounts use Tailscale login names. Tailnet grants decide
who can read each account's document and who can create, replace, or delete it
through the HTTP API. Documents are stored locally in bbolt; you or your
applications supply their contents.

Use it for account discovery between trusted users and applications on a
tailnet. It does not provide public internet discovery or Mastodon/ActivityPub
federation, host the services its documents link to, or act as a login provider.
It also does not automatically build a directory from your Tailscale users.

## Build

```sh
nix run .#nix -- build .#webfinger                      # binary; runs tests
nix run .#nix -- run .#image.copyToDockerDaemon         # image webfinger:0.1.0
```

`.#nix` is Nix 2.34 with go2nix's resolver plugin loaded; it works with any
host Nix. Inside `nix develop`, plain `nix` is that wrapper.

After changing `go.mod`: `nix develop -c go2nix generate .`

## Tailnet setup

Enable HTTPS certificates, define the Service `svc:webfinger` on `tcp:443`, and
create an OAuth client with scope `policy_file:read`. Then add to the policy:

```jsonc
"tagOwners":     { "tag:webfinger": ["autogroup:admin"] },
"autoApprovers": { "services": { "svc:webfinger": ["tag:webfinger"] } },
"grants": [{
  "src": ["group:engineering"],
  "dst": ["svc:webfinger"],
  "ip":  ["tcp:443"],
  "app": {
    "github.com/ToxicPine/webfinger/cap/webfinger": [
      { "actions": ["read"],          "accounts": ["group:engineering"] },
      { "actions": ["read", "write"], "accounts": ["autogroup:self"] }
    ]
  }
}]
```

`accounts` accepts `*` (any account), login names, `group:<name>` (from the
policy's `groups`), and `autogroup:self` (never matches tagged callers).
Grants add up; everything else is denied.

## Run

```sh
docker run -v webfinger:/var/lib/webfinger \
  -e WEBFINGER_TS_TAGS=tag:webfinger \
  -e WEBFINGER_TS_AUTHKEY=tskey-auth-… \
  -e WEBFINGER_TS_API_CLIENT_ID=… \
  -e WEBFINGER_TS_API_CLIENT_SECRET=tskey-client-… \
  webfinger:0.1.0
```

| variable | default | |
|---|---|---|
| `WEBFINGER_TS_STATE_DIR` | image: `/var/lib/webfinger/tailscale` | tsnet state |
| `WEBFINGER_DB_PATH` | image: `/var/lib/webfinger/accounts.db` | bbolt file, outside the state dir |
| `WEBFINGER_TS_TAGS` | required | comma-separated node tags |
| `WEBFINGER_TS_API_CLIENT_ID`, `…_SECRET` | required | OAuth client for policy groups |
| `WEBFINGER_TS_AUTHKEY` | | first join only |
| `WEBFINGER_TS_HOSTNAME` | `webfinger` | |
| `WEBFINGER_TS_SERVICE` | `svc:webfinger` | |
| `WEBFINGER_TS_SERVICE_PORT` | `443` | |
| `WEBFINGER_TS_TAILNET` | `-` | the OAuth client's tailnet |
| `WEBFINGER_POLICY_TTL` | `1m` | group cache, 5s–1h |
| `WEBFINGER_LOG_LEVEL` | `info` | `debug` adds tsnet internals |

Unknown `WEBFINGER_*` variables and any `TS_*`, `TSNET_*` or `NLDEBUG` are rejected
at startup. Logs are JSON on stderr.

## Deploy (Fly)

Set the app name in `fly.toml` to your own Fly app name (shown below as
`your-webfinger-app`). The configuration runs one machine with a volume and
no public IPs. Secrets: `WEBFINGER_TS_AUTHKEY`,
`WEBFINGER_TS_API_CLIENT_ID`, `WEBFINGER_TS_API_CLIENT_SECRET`.

```sh
nix run .#nix -- run .#image.copyTo -- docker://registry.fly.io/your-webfinger-app:<tag> --dest-creds "x:$(fly auth token)"
fly deploy --image registry.fly.io/your-webfinger-app:<tag> --ha=false --no-public-ips
```

## Use

```sh
base=https://webfinger.<tailnet>.ts.net
curl "$base/.well-known/webfinger?resource=acct:alice@example.com"           # read
curl -X PUT -H 'Content-Type: application/jrd+json' --data @alice.jrd.json \
  "$base/accounts?resource=acct:alice@example.com"                          # write
curl -X DELETE "$base/accounts?resource=acct:alice@example.com"              # write
```

`alice.jrd.json` is a JRD whose `subject` is the resource. Without permission
the server answers 403.
