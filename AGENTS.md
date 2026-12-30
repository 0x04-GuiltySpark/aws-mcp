# Streaming Tech AWS MCP development

This Python service exposes explicitly selected AWS `AssumeRole` sessions over stateless Streamable HTTP. `server.py` starts the FastMCP ASGI service; `admin_server.py` starts the separate admin service; `src/configuration.py` loads settings and validates accounts; `src/vault.py` owns the encrypted vault; `src/transfer.py` defines the authenticated pull between the services; `src/admin/` contains the pull endpoint and web interface; `src/sessions.py` manages isolated in-memory STS sessions; `src/queries.py` runs bounded Botocore calls and pagination; `src/exports.py` writes symlink-safe private JSONL exports; `src/http_boundary.py` provides the shared `SanitisedHTTP` ASGI middleware; and `src/security.py` owns credential redaction and sanitised logging. See [README.md](README.md) for setup and [docs/tools.md](docs/tools.md) for tool contracts.

Use Docker from the repository root:

```bash
docker build --target test -t aws-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/aws-mcp:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest as the non-root runtime user. The runtime target imports the application as that user.

Follow the Ruff and pytest configuration in `pyproject.toml`: Python 3.12+, LF line endings, 100-character line length and locked `uv.lock` dependencies. Add focused pytest coverage for changed behaviour, using Botocore stubbers and real local HTTP checks without live AWS credentials. Keep `src/http_boundary.py` aligned with other Streaming Tech Python MCP sidecars so HTTP boundary fixes remain easy to share. Make focused changes and preserve unrelated work.

Before publishing a branch or PR, review every proposed commit for code quality and plain language, including identifiers, comments, documentation, test names and commit messages. Describe the actual operation or behaviour and remove vague claims and unnecessary terminology. Keep PR descriptions brief and focused on the problem and solution.

Keep the implementation, documentation, examples, tests, tool descriptions and MCP server instructions independent of specific customers, deployments, agent harnesses, skills and operational workflows.

Document service capabilities, configuration, tool contracts, permissions, technical usage and security boundaries. Business rules, monitoring thresholds, reporting formats, escalation policies, scheduled tasks and organisation-specific workflows belong in the consuming application.

Do not assume that MCP clients have shell access, local filesystem access, persistent memory or an interactive human operator. Document any optional capabilities that require these features separately.

Keep tests and examples free of real AWS account IDs or credentials. Preserve encrypted credential storage, memory-only credentials in the MCP service, one vault writer, no ambient providers, no SDK wire logging, explicit session verification, TLS `verify=true` defaults with isolated client caches, streaming SSE pass-through in `SanitisedHTTP`, no-retry SDK semantics and symlink-safe export writes.
