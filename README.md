# Streaming Tech AWS MCP

Connect an MCP client to one or more AWS accounts over stateless Streamable HTTP. Access keys are managed in a web interface and stored encrypted; clients open explicit named `AssumeRole` sessions verified with STS, run bounded Boto3 SDK queries across accounts and regions, and optionally stream large result sets to private JSONL files in a shared export directory.

The service runs in Docker as a non-root user with a read-only root filesystem, enforces credential redaction across tool results, exports and logs, and requires no AWS credentials or AWS CLI inside the client container.

## Requirements

- Docker Engine with Docker Compose.
- A static-key IAM source user and one or more target IAM roles that trust it.
- An MCP client supporting Streamable HTTP.
- Outbound HTTPS access to AWS STS and target AWS service endpoints, plus GHCR (or PyPI for source builds).

## Why it exists

AWS publishes official MCP tooling — including the [Open Source MCP Servers for AWS](https://awslabs.github.io/mcp/) ([awslabs/mcp](https://github.com/awslabs/mcp), such as `aws-api-mcp-server`) and the unified managed **AWS MCP Server** (part of the Agent Toolkit for AWS). Those projects are well suited to developer workstations with local AWS CLI profiles, documentation lookups and curated service workflows.

Streaming Tech AWS MCP exists for a different operational model: a containerised MCP service providing isolated AWS credentials, explicit account selection and bounded SDK operations to compatible MCP clients without exposing AWS credentials in the client environment or allowing an implicit default account to be queried by mistake.

| Dimension | Streaming Tech AWS MCP | Official AWS MCP tooling (`awslabs/mcp` / AWS MCP Server) |
| --- | --- | --- |
| **Credential isolation** | **Pro:** Source keys are stored encrypted by a separate admin service and held only in memory by the MCP service; the client environment has no `~/.aws`, env vars or IMDS access, and refreshed STS tokens are redacted from responses, exports and logs. | **Con (local stdio):** Local servers such as `aws-api-mcp-server` typically run inside the client environment using local `~/.aws` or ambient credentials. Managed SigV4/OAuth endpoints improve isolation but require a local AWS CLI/proxy or browser OAuth setup. |
| **Multi-account safety** | **Pro:** Every account query requires an explicit `session_id` returned by `aws_open_session(profile)` and verified via `sts:GetCallerIdentity`. Default and source-only profiles are rejected, multiple accounts can stay open concurrently without colliding, and continuation tokens are bound to account, role, region and parameters. | **Con:** Local profile selection often relies on a single configured profile or CLI `--profile` flags where ambient defaults can leak across commands unless carefully wrapped. |
| **Large datasets & context limits** | **Pro:** Bounded `inline`, `paginated` and optional `file` modes control response size; deployments with a shared export directory can stream results page-at-a-time to private `0600` JSONL files (up to 4 GiB) instead of returning large inventories inline. | **Con:** Responses are returned inline through MCP tool output, which can truncate or saturate context windows on large account inventories. |
| **Deployment & client support** | **Pro:** Single hardened, multi-architecture (AMD64/ARM64) Streamable HTTP Docker container compatible with any Streamable HTTP MCP client, with stateless reconnects across restarts. | **Mixed:** Official open-source servers are split across many per-service stdio packages (`uvx`); the managed AWS MCP Server requires OAuth or a SigV4 proxy. |
| **Authentication methods** | **Con:** Intentionally supports only direct static-key `AssumeRole`. No AWS SSO / IAM Identity Center, MFA prompts, `credential_process`, web identity or instance metadata. | **Pro:** Supports standard AWS CLI authentication including IAM Identity Center (`aws sso login`), OAuth, MFA and custom credential processes. |
| **Tool surface & guidance** | **Con:** Exposes raw Boto3 SDK discovery (`aws_list_services`, `aws_list_operations`) and execution (`aws_call`, `aws_batch_call`) with no bundled AWS documentation search or curated Terraform/CDK/CFN wizards. | **Pro:** Includes AWS documentation search, curated service-specific tools (Cost Explorer, CloudFormation, EKS, Diagrams, etc.) and CLI command guidance. |

Choose the official AWS MCP tooling when you want interactive local workstation workflows, AWS SSO/OAuth sign-in or bundled AWS documentation and service wizards. Choose Streaming Tech AWS MCP when you run containerised or multi-account MCP clients that need strict credential isolation, explicit account attribution and bounded SDK operations.

## Configure AWS authentication

Accounts come only from the admin service. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_PROFILE`, `AWS_ENDPOINT_URL`), instance metadata, web identity tokens and external credential processes are disabled.

### 1. Create a dedicated source IAM user and target roles

1. Create a dedicated IAM user (for example `aws-mcp-source`) with **no direct AWS resource permissions**. Attach an inline policy allowing only `sts:AssumeRole` on the exact target role ARNs you want this sidecar to access:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": [
        "arn:aws:iam::111111111111:role/ReadOnlyAudit",
        "arn:aws:iam::222222222222:role/StagingReadOnly"
      ]
    }
  ]
}
```

2. Generate an access key pair (`AKIA...`) for that source user.
3. In each target AWS account, create or select an IAM role with the least-privilege permissions your agent needs (for example `ReadOnlyAccess` or a tighter custom policy) and add a trust policy permitting the source IAM user ARN to assume it:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::999999999999:user/aws-mcp-source"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

IAM is the access-control boundary: `aws_call` can invoke any Boto3 operation permitted by the assumed role. Keep role policies read-only unless your workflow explicitly authorises AWS mutations.

### 2. Add the key and roles

Accounts are managed in a separate admin service that runs from the same image. It stores them in one encrypted file and serves a web interface for adding, testing and replacing them. The MCP service collects accounts from it over an encrypted connection and keeps them only in memory. See the [admin service guide](docs/admin-service.md) for the security model, key backup, rotation and remote deployment.

- An **access key** is the long-term `AKIA...` key of the source user. Temporary `ASIA...` keys are rejected.
- A **profile** names one role, its access key and a default region, with an optional session length and session name. MCP clients choose accounts by profile name; there is no default profile.
- MFA, external IDs, credential processes, web identity and chained roles are not supported.
- Changes apply the next time a client lists profiles or opens a session. Sessions already open keep the settings they started with.

## Configure Docker

Use the image `ghcr.io/streaming-tech/aws-mcp:latest`, published from [Streaming-Tech/aws-mcp](https://github.com/Streaming-Tech/aws-mcp).

Create a writable export directory owned by UID/GID `1000` (`mkdir -m 700 -p /path/to/exports`) unless you disable file exports with `AWS_MCP_ENABLE_FILE_EXPORT=false`. Generate two different keys by running `openssl rand -hex 32` twice, choose a password of at least 12 characters for the web interface, and create a `.env` file next to your Compose file:

```dotenv
AWS_MCP_VAULT_KEY=<first 64-digit key>
AWS_MCP_SHARED_SECRET=<second 64-digit key>
AWS_MCP_ADMIN_PASSWORD='<web interface password>'
AWS_MCP_EXPORT_DIR=/path/to/exports
AWS_MCP_CLIENT_EXPORT_DIR=/tmp/aws-mcp
AWS_MCP_PORT=8000
```

Keep a copy of the vault key somewhere other than the vault backup, such as a password manager. Accounts cannot be recovered without it.

Set `AWS_MCP_CLIENT_EXPORT_DIR` to the path where your MCP client sees the mounted export directory (for example `/tmp/aws-mcp` if both containers mount it there, or `/path/to/exports` when the client runs directly on the host).

Keep `.env` private and outside source control (`chmod 600 .env`).

### Run on a Docker host

Use [docker-compose.yml](docker-compose.yml) when your MCP client runs on the host. It publishes the port on loopback so your host client can connect to **`http://127.0.0.1:8000/mcp`**. The web interface is at **`http://127.0.0.1:8001`**.

```bash
docker compose up -d
```

### Run as a sidecar

Use [docker-compose.sidecar.yml](docker-compose.sidecar.yml) when your MCP client runs in a Docker stack. Attach the client to the template's private `mcp` network and connect to **`http://aws-mcp:8000/mcp`**. Mounting the export directory into the client container is optional and only required if the client uses `output="file"`; clients without shared filesystem access can use `inline` or `paginated` output. For remote or gateway deployments where no client shares an export directory, set `AWS_MCP_ENABLE_FILE_EXPORT=false` and omit the `/tmp/aws-mcp` volume mount so file output is neither advertised nor accepted. The web interface is on the separate `admin-ui` network for your reverse proxy; add its public host name to `AWS_MCP_ADMIN_ALLOWED_HOSTS`. The template sets `hostname: aws-mcp` so DNS rebinding protection accepts the service DNS name.

```bash
docker compose -f docker-compose.sidecar.yml up -d
```

If your Compose stack uses a different service DNS name without matching `hostname`, add that name to `AWS_MCP_ALLOWED_HOSTS` (for example `AWS_MCP_ALLOWED_HOSTS=aws:8000`).

The MCP endpoint trusts connected clients. Keep access on loopback or a private agent network; use an authenticated TLS gateway for access from another host.

## Configuration

These settings configure the MCP service; the [admin service guide](docs/admin-service.md#settings) lists the others. Settings are read at startup, so recreate the container after changing them. Accounts are collected whenever a client lists profiles or opens a session.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AWS_MCP_ADMIN_URL` | Required | URL of the admin service, for example `http://aws-mcp-admin:8001` |
| `AWS_MCP_SHARED_SECRET` | Required | 64 hex digits, matching the admin service. `AWS_MCP_SHARED_SECRET_FILE` reads it from a file instead |
| `AWS_MCP_PORT` | `8000` | HTTP listening port (`1`–`65535`); Compose templates use it for host mapping and health |
| `AWS_MCP_ALLOWED_HOSTS` | Unset | Optional comma-separated extra `host` or `host:port` values allowed by DNS rebinding protection |
| `AWS_MCP_ENABLE_FILE_EXPORT` | `true` | Set `false` to disable `output="file"` completely (omits file export from tool schemas, descriptions, instructions and error guidance, and removes the export directory mount requirement) |
| `AWS_MCP_CLIENT_EXPORT_DIR` | `/tmp/aws-mcp` | Where clients see the export directory; reported in `file.path`. The container always writes to `/tmp/aws-mcp` |
| `AWS_MCP_MAX_SESSIONS` | `10` | Maximum simultaneous active `AssumeRole` sessions (`1`–`100`) |
| `AWS_MCP_SESSION_IDLE_TIMEOUT` | `3600` | Idle session expiry in seconds (`1`–`604800`) |
| `AWS_MCP_QUERY_MAX_RESULTS` | `500` | Default primary result limit per query (`1`–`10000000`) |
| `AWS_MCP_RESPONSE_MAX_BYTES` | `1048576` | Default inline byte budget (`1`–`16777216`) |
| `AWS_MCP_REQUEST_TIMEOUT` | `30` | Per-query SDK read timeout and pagination budget in seconds (`1`–`300`) |
| `AWS_MCP_MAX_CONCURRENCY` | `4` | Maximum concurrent SDK calls (`1`–`32`) |
| `AWS_MCP_BATCH_MAX_CALLS` | `20` | Maximum requests per `aws_batch_call` (`1`–`100`) |
| `AWS_MCP_EXPORT_RETENTION` | `86400` | Export file retention in seconds before automatic cleanup (`1`–`2592000`) |
| `AWS_MCP_EXPORT_MAX_BYTES` | `268435456` | Maximum byte size per single JSONL export (`1`–`4294967296`) |
| `AWS_MCP_EXPORT_TOTAL_MAX_BYTES` | `4294967296` | Maximum combined reserved bytes across all active and stored exports (`1`–`17179869184`) |
| `AWS_MCP_EXPORT_MAX_FILES` | `64` | Maximum simultaneous export inodes retained in the export directory (`1`–`1000`) |

## Connect and verify

Add the appropriate `/mcp` URL to your client's Streamable HTTP configuration. For a client running on the Docker host, a typical entry is:

```json
{
  "mcpServers": {
    "aws": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Client configuration formats vary; use `http://aws-mcp:8000/mcp` when the client runs on the sidecar Docker network.

1. Open the web interface, sign in and add your first access key and profile. **Test and save** checks that the service can assume its role before storing it.
2. Check container status with `docker compose ps` and request `curl --fail http://127.0.0.1:8000/health`. HTTP 200 reports `{"status": "ok"}`.
3. Connect through your MCP client and call `aws_list_profiles` to confirm your configured role profiles are discovered.
4. Call `aws_open_session(profile)` and verify the returned `account`, `arn` and `region`.
5. Run a small read-only query such as `aws_list_regions(session_id)` or `aws_call` with `service: "sts"`, `operation: "GetCallerIdentity"`.

For a sidecar deployment, check `/health` from the shared client network; the example also provides a Docker health check. Inspect startup errors with `docker compose logs --tail 50 aws-mcp` or the same command for `aws-mcp-admin`.

## Tools and troubleshooting

Connected MCP clients receive server instructions and ten tools covering profile discovery, session lifecycle, offline SDK discovery, single calls and bounded batch calls. See the [tools guide](docs/tools.md) for input contracts, output modes, TLS override rules and error codes.

| Symptom | Check |
| --- | --- |
| Startup fails | Read the logged setting error and (when `AWS_MCP_ENABLE_FILE_EXPORT=true`) confirm `/tmp/aws-mcp` is writable by UID/GID `1000` |
| `CONFIGURATION_ERROR` | The admin service rejected the MCP service. Set the same `AWS_MCP_SHARED_SECRET` on both, and check that `AWS_MCP_ADMIN_URL` is the address of the admin service |
| `VAULT_UNAVAILABLE` warning | The admin service cannot be reached. Accounts already received keep working until the MCP service restarts |
| `VAULT_EMPTY` warning | Add a profile in the web interface |
| Sign-in returns to the login page | The browser refused a secure cookie over plain HTTP. Use HTTPS or set `AWS_MCP_ADMIN_INSECURE_HTTP_COOKIES=true` |
| Web interface returns `421` | Add the host name in the browser's address bar to `AWS_MCP_ADMIN_ALLOWED_HOSTS` |
| `SESSION_NOT_FOUND` / `SESSION_EXPIRED` | Reopen the explicitly selected profile with `aws_open_session` and verify identity; do not automatically replay uncertain writes |
| STS read timeout on `aws_open_session` | Check outbound HTTPS connectivity and whether a host VPN is intercepting or dropping traffic to `sts.<region>.amazonaws.com` |
| `421 Misdirected Request` / Host error | Match container `hostname` to the Compose service name or set `AWS_MCP_ALLOWED_HOSTS` |
| `RESPONSE_LIMIT` | Narrow AWS-side filters, use `output="paginated"`, or use `output="file"` to stream JSONL to the shared export directory |
| `OPERATOR_APPROVAL_REQUIRED` | `verify=false` disables TLS verification and requires both explicit operator approval and `operator_approved=true` per request |

## Build and development

Docker is the development environment. Run these commands from the project directory:

```bash
docker build --target test -t aws-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/aws-mcp:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest (including mocked Boto3/STS sessions, TLS verification isolation, export security, HTTP boundary SSE streaming and real local HTTP restart recovery) as the non-root runtime user. The runtime target verifies both services import cleanly as that user.

For local Python iteration with `uv`:

```bash
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked pytest -q
```

## Licence

Copyright 2026 Streaming Tech. Licensed under the [Functional Source License, Version 1.1, Apache 2.0 Future License](LICENSE.md). Each version becomes available under Apache 2.0 two years after its release. Dependencies retain their respective licences.
