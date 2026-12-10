# Streaming Tech AWS MCP development

This Python service exposes explicitly selected AWS `AssumeRole` sessions over stateless Streamable HTTP. `server.py` starts the FastMCP ASGI service; `src/configuration.py` loads settings and eligible profiles from `/config/.aws`; `src/sessions.py` manages isolated in-memory STS sessions; `src/queries.py` runs bounded Botocore calls and pagination; `src/exports.py` writes symlink-safe private JSONL exports; `src/http_boundary.py` provides the shared `SanitisedHTTP` ASGI middleware; and `src/security.py` owns credential redaction and sanitised logging. See [README.md](README.md) for setup and [docs/tools.md](docs/tools.md) for tool contracts.

Use Docker from the repository root:

```bash
docker build --target test -t aws-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/aws-mcp:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest as the non-root runtime user. The runtime target imports the application as that user.

Follow the Ruff and pytest configuration in `pyproject.toml`: Python 3.12+, LF line endings, 100-character line length and locked `uv.lock` dependencies. Add focused pytest coverage for changed behaviour, using Botocore stubbers and real local HTTP checks without live AWS credentials. Keep `src/http_boundary.py` aligned with other Streaming Tech Python MCP sidecars so HTTP boundary fixes remain easy to share. Make focused changes and preserve unrelated work.

Before publishing a branch or PR, review every proposed commit for code quality and plain language, including identifiers, comments, documentation, test names and commit messages. Describe the actual operation or behaviour and remove vague claims and unnecessary terminology. Keep PR descriptions brief and focused on the problem and solution.

Keep implementation, documentation and tests independent of specific customers, deployment names and real AWS account IDs or credentials. Preserve dedicated-file credential isolation, no ambient providers, no SDK wire logging, explicit session verification, TLS `verify=true` defaults with isolated client caches, streaming SSE pass-through in `SanitisedHTTP`, no-retry SDK semantics and symlink-safe export writes.
