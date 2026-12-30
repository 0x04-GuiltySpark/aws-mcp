# Admin service

The admin service stores AWS accounts in one encrypted file and provides a web interface for managing them. It runs from the same image as the MCP service, with a different command:

```bash
/app/.venv/bin/python /app/admin_server.py
```

```text
browser ──────> admin service :8001 <────── MCP service <────── MCP clients
                       │
                /data/vault.enc
```

The two services share no volume. When a client lists profiles or opens a session, the MCP service asks the admin service for the current accounts and keeps them only in memory. It never has the vault key.

## Security model

**The vault file** is encrypted and authenticated with AES-256-GCM. A backup, file share or other process that can read `/data` sees only ciphertext. The key is supplied through the environment or a mounted file, and startup fails if that file is inside `/data`.

**Account pulls** use a shared secret that is never sent. The MCP service signs each request with it, and the admin service encrypts each reply with a key derived from that secret and the request. Someone recording the traffic learns neither the accounts nor the secret, and cannot replay an old reply. Pulls are therefore protected even over plain HTTP, while the secret stays private.

**The web interface** requires a username and password and has these protections:

- Five failed sign-ins block all sign-ins for five minutes. The limit covers everyone, because clients behind a proxy share one address.
- Sessions end after 30 minutes without use, after eight hours, on sign-out and when the service restarts.
- Session cookies are `Secure`, `HttpOnly` and `SameSite=Strict`. Changes also need a matching `Origin` header and a per-session token.
- Connections that do not send a request within ten seconds are closed. Put a reverse proxy in front if the service faces an untrusted network, because it does not otherwise limit connections.
- Requests for unknown host names are refused, and a strict content security policy allows only the service's own scripts and styles.
- Saved secrets are never displayed. Access keys and private keys can be replaced but not viewed.

**What this does not protect against:**

- Anyone who can read the services' environment, such as an administrator of the Docker host, has the vault key and shared secret.
- Anyone with the shared secret who can reach the service can collect every account.
- Someone who recorded earlier pulls could decrypt them if the shared secret leaks later. Use HTTPS between hosts to prevent this.
- Someone who captured a pull request can send it again until the shared secret changes. This is an accepted risk: they cannot read the replies, but can watch their size for signs that accounts have changed, and can add load to the service. Block `/v1/vault` at your proxy if MCP services do not use it, and limit who can reach the port.
- Replacing `vault.enc` with an older copy is not detected. Control who can write to `/data` and its backups.
- The web interface itself does not provide HTTPS. Without a proxy that does, the password and new credentials cross the network unencrypted.
- Deleting or replacing an account does not revoke it. Also deactivate the IAM key at the provider, and close open MCP sessions.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `AWS_MCP_VAULT_KEY` † | Required | Key that encrypts the vault: 64 hex digits |
| `AWS_MCP_SHARED_SECRET` † | Required | Secret shared with the MCP service, in the same format. It must differ from the vault key |
| `AWS_MCP_ADMIN_PASSWORD` † | Required | Web interface password, at least 12 characters |
| `AWS_MCP_ADMIN_USERNAME` | `admin` | Web interface username |
| `AWS_MCP_ADMIN_ALLOWED_HOSTS` | Unset | Comma-separated `host` or `host:port` values accepted by the web interface, besides `localhost`, `127.0.0.1` and the container's host name |
| `AWS_MCP_ADMIN_SESSION_TTL` | `1800` | Seconds without use before a session ends (`60`–`28800`) |
| `AWS_MCP_ADMIN_INSECURE_HTTP_COOKIES` | `false` | Set `true` to allow sign-in over plain HTTP. Most browsers do not need it for `localhost` |
| `AWS_ADMIN_UI_PORT` | `8001` | Port for the web interface and for MCP service requests |

† Add `_FILE` to the name to read the value from a file instead, such as a Docker secret at `/run/secrets/<name>`.

Generate each key with `openssl rand -hex 32`. In a Compose `.env` file, put a password containing `$` inside single quotes.

The service must be able to write to `/data`. A new named volume is ready for the default UID/GID `1000`. To run as another user, bind mount a host directory that you have created with that owner and mode `0700`; Docker resets the ownership of an empty named volume to `1000` each time it is mounted.

Run only one admin service for each vault, and stop the old container before starting its replacement.

## Back up and restore

Download the encrypted vault from the **Vault** page or copy `/data/vault.enc`. Store the vault key separately: a backup is useless without it, and anyone holding both can read every account.

To restore, stop the admin service, put the backup at `/data/vault.enc` with its original owner and mode `0600`, then start the service with the key that was in use when the backup was made.

## Rotate keys and passwords

**Password:** change `AWS_MCP_ADMIN_PASSWORD` and recreate the admin service.

**Shared secret:** change `AWS_MCP_SHARED_SECRET` on both services and recreate them. The MCP service has no accounts until both match.

**Vault key:** back up the vault, stop the admin service, then run this once with the same volume, using the new and old keys:

```bash
docker run --rm --user 1000:1000 --network none \
  -v <vault-volume>:/data \
  -e AWS_MCP_VAULT_KEY -e AWS_MCP_VAULT_KEY_PREVIOUS \
  ghcr.io/streaming-tech/aws-mcp:latest \
  /app/.venv/bin/python -m src.vault rekey
```

Start the admin service with the new key. Old backups still need the old key.

If a key may have been exposed, rotate the AWS credentials too. Changing the vault key does not protect copies that were already taken.

## Run on another host

The admin service can run anywhere the MCP service can reach. Set `AWS_MCP_ADMIN_URL` on the MCP service to its address, such as `https://accounts.example.com`. A path is allowed when a proxy adds one, but redirects are not followed.

Several MCP services can use one admin service with the same shared secret. All of them receive every account.

If the admin service is unavailable, a running MCP service continues with the accounts it last received and reports `VAULT_UNAVAILABLE`. An MCP service that starts during an outage is healthy but has no accounts until the admin service returns.

## Reverse proxy examples

Use a proxy to provide HTTPS for the web interface. It must keep the original `Host` header. Add the public host name to `AWS_MCP_ADMIN_ALLOWED_HOSTS`, for example `AWS_MCP_ADMIN_ALLOWED_HOSTS=accounts.example.com`. If MCP services do not connect through the proxy, you can block `/v1/vault` there.

Caddy:

```text
accounts.example.com {
    reverse_proxy aws-mcp-admin:8001
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name accounts.example.com;
    ssl_certificate /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;

    location / {
        proxy_pass http://aws-mcp-admin:8001;
        proxy_set_header Host $http_host;
    }
}
```

Traefik labels on the admin service:

```yaml
labels:
  - traefik.enable=true
  - traefik.http.routers.aws-mcp-admin.rule=Host(`accounts.example.com`)
  - traefik.http.routers.aws-mcp-admin.entrypoints=websecure
  - traefik.http.routers.aws-mcp-admin.tls=true
  - traefik.http.services.aws-mcp-admin.loadbalancer.server.port=8001
```

For Docker Swarm, put these labels under `deploy`.

## Firewall suggestions

The web interface is designed to be safe wherever it can be reached, but limiting access reduces exposure:

- Allow port `8001` only from the MCP service and from your reverse proxy or administrators' network.
- Allow the admin service outbound HTTPS, which **Test and save** uses. **Save without testing** works without it.

Ports published by Docker can bypass host firewall tools such as `ufw`. Publish to a specific address, such as `127.0.0.1:8001:8001`, leave the port unpublished and use a Docker network, or add rules to Docker's `DOCKER-USER` chain.

## Logs

The service logs sign-ins, failed sign-ins, tests, downloads and changes with the item name, result and vault revision. It never logs submitted values.
