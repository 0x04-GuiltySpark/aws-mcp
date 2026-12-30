# Tools and contracts

All AWS account operations require an explicit `session_id` returned by `aws_open_session`. Offline SDK discovery tools inspect the installed Botocore models without opening a session or contacting AWS.

## Tool catalogue

| Tool | Purpose | Read-only | Inputs |
| --- | --- | --- | --- |
| `aws_list_profiles` | List eligible named direct `AssumeRole` profiles collected from the admin service, with any warnings | Yes | None |
| `aws_open_session` | Assume the selected role and verify account and ARN with `sts:GetCallerIdentity` | No (creates session) | `profile` |
| `aws_list_sessions` | List active sessions and their verified identities | Yes | None |
| `aws_session_info` | Inspect one active session; reports expiry or restart loss explicitly | Yes | `session_id` |
| `aws_close_session` | Close one session and release cached SDK clients | No (closes session) | `session_id` |
| `aws_list_regions` | Run EC2 `DescribeRegions` under the selected session | Yes | `session_id`, optional `region` |
| `aws_list_services` | List all services in the installed Botocore SDK (offline) | Yes | None |
| `aws_list_operations` | List operation names for a service, or inspect one operation's input shape (offline) | Yes | `service_name`, optional `operation` |
| `aws_call` | Execute a Boto3 SDK operation under `session_id` with bounded output and redaction | Depends on IAM | `request` (`Query` object) |
| `aws_batch_call` | Execute 1–`AWS_MCP_BATCH_MAX_CALLS` independent `Query` items across sessions | Depends on IAM | `requests` (list of `Query` dicts) |

## `aws_call` request fields

| Field | Default | Notes |
| --- | --- | --- |
| `session_id` | Required | Active session ID from `aws_open_session` |
| `service` | Required | Botocore service name (for example `ec2`, `s3`, `iam`, `cloudwatch`) |
| `operation` | Required | AWS API name (`ListBuckets`) or Boto3 method name (`list_buckets`) |
| `parameters` | `{}` | SDK operation parameters; `PaginationConfig` is rejected in favour of tool limits |
| `region` | Profile region | Optional AWS region override for this call |
| `output` | `inline` | `inline` (bounded pages), `paginated` (single SDK page), or `file` (JSONL export, when `AWS_MCP_ENABLE_FILE_EXPORT=true`) |
| `max_results` | `AWS_MCP_QUERY_MAX_RESULTS` | Primary result count cap (`1`–`10000000`) |
| `max_bytes` | `AWS_MCP_RESPONSE_MAX_BYTES` (`256 MiB` for `file`) | Encoded data cap (`1024` bytes up to `16 MiB` inline, or `4 GiB` for `file` when enabled) |
| `continuation_token` | `null` | Resume token cryptographically bound to account, role, region, operation and parameters |
| `verify` | `true` | Strict boolean; `false` disables TLS certificate verification for this call only |
| `operator_approved` | `false` | Strict boolean required alongside `verify=false` to acknowledge explicit operator approval |

## Output modes and pagination

- **`inline`:** Collects SDK pages up to `max_results`, `max_bytes` (max `16 MiB`) or `AWS_MCP_REQUEST_TIMEOUT`. Returns `pages`, `pages_returned`, `complete`, and a `continuation_token` if more data remains.
- **`paginated`:** Returns at most one SDK page and a `continuation_token` if further pages exist.
- **`file` (optional; requires `AWS_MCP_ENABLE_FILE_EXPORT=true` and a shared export directory):** Streams sanitised pages line-by-line into a private `0600` JSONL file inside `/tmp/aws-mcp` (without symlinks or overwrites) and returns `file` metadata (`path`, `bytes`, `format`) using `AWS_MCP_CLIENT_EXPORT_DIR`. Clients without shared filesystem access should use `inline` or `paginated`, or deploy with `AWS_MCP_ENABLE_FILE_EXPORT=false` so `file` is omitted from tool schemas and server instructions. Each JSONL line is `{"data": <aws-page>}` (for example, local inspection with `jq -c '.data.Reservations[]?.Instances[]? | {InstanceId, State}' <path>`).
- **Operations without SDK paginators:** Return `pagination: "native_parameters"` and preserve native next-token fields unchanged in response data.
- **Continuation tokens:** May be reused after reopening the same profile/role in a new session, but cannot cross accounts, roles, regions, operations or parameters.

## TLS verification and safety boundaries

- Certificate verification defaults to `verify=true` on every call, including every `aws_batch_call` item and continuation request.
- Setting `verify=false` without `operator_approved=true` fails closed with `OPERATOR_APPROVAL_REQUIRED` before any SDK client is created.
- Verified and unverified SDK clients are cached separately; an unverified call never alters defaults for subsequent calls, STS session opening or credential refresh.
- Unverified calls log a server warning and include a `warnings` list in both successful and failed responses.
- Binary fields are sanitised and base64-encoded (`{"encoding": "base64", "data": "..."}`); streaming response bodies (`StreamingBody`) are closed and rejected with `UNSUPPORTED_STREAM`.
- Failed or timed-out SDK calls are never automatically retried (`total_max_attempts: 1`). Reconcile state before repeating a write.

## Account warnings

Listing profiles returns a `warnings` array, and opening an unknown profile includes the same warnings, when accounts may be missing or out of date:

| Code | Meaning |
| --- | --- |
| `VAULT_UNAVAILABLE` | The admin service cannot be reached. Results use the accounts last received, at `last_pulled_at`, or none if that is `null` |
| `VAULT_EMPTY` | The admin service has no usable profiles |

## Structured error codes

| Code | Meaning |
| --- | --- |
| `CONFIGURATION_ERROR` | The admin service rejected this service's shared secret or returned an invalid response |
| `INVALID_PROFILE` | Requested profile does not exist in the admin service; there is no default profile |
| `SESSION_REQUIRED` | Empty or missing `session_id` |
| `SESSION_NOT_FOUND` | Unknown, closed or post-restart lost session; reopen explicitly and verify identity |
| `SESSION_EXPIRED` | Session idle timeout elapsed; reopen explicitly and verify identity |
| `SESSION_LIMIT` | `AWS_MCP_MAX_SESSIONS` reached; close an unused session first |
| `SESSION_BUSY` | Cannot close a session while a query is executing on it |
| `IDENTITY_MISMATCH` | STS `GetCallerIdentity` account or role ARN did not match the selected profile |
| `INVALID_OPERATION` | Operation does not exist on the selected Botocore service |
| `INVALID_ARGUMENT` | Arguments failed schema or Botocore parameter validation |
| `INVALID_LIMIT` | Requested `max_bytes` exceeds the `16 MiB` inline ceiling |
| `INVALID_CONTINUATION` | Continuation token does not match the current role, region, operation and parameters, or operation has no SDK paginator |
| `OPERATOR_APPROVAL_REQUIRED` | `verify=false` supplied without `operator_approved=true` |
| `RESPONSE_LIMIT` | Single AWS page exceeds `max_bytes`; increase `max_bytes`, narrow filters or use `output="file"` |
| `RESULT_LIMIT` | Non-paginated operation returned more items than `max_results` |
| `UNSUPPORTED_STREAM` | AWS operation returned a streaming body |
| `EXPORT_QUOTA` | Export directory reached `AWS_MCP_EXPORT_MAX_FILES` or `AWS_MCP_EXPORT_TOTAL_MAX_BYTES` (`execution_started: false`) |
| `EXPORT_LIMIT` | Single export write exceeded its reserved `AWS_MCP_EXPORT_MAX_BYTES` limit |
| `EXPORT_ERROR` | Export directory write failed or path changed during writing |
| `BATCH_LIMIT` | `aws_batch_call` received zero or more than `AWS_MCP_BATCH_MAX_CALLS` items |
| `BATCH_RESPONSE_LIMIT` | Combined batch output exceeded `16 MiB` (item already executed) |
| `SERVICE_BUSY` | This server's own `AWS_MCP_MAX_CONCURRENCY` limit was reached and nothing was sent to AWS (`execution_started: false`) |
| `RATE_LIMITED` | AWS is limiting requests (`aws_code`, `aws_message`). Wait `retry_after_seconds`, or at least a minute if it is absent, before any further call |
| `AWS_ERROR` | AWS returned another service error (`aws_code`, `http_status`, `request_id`) |
| `AWS_SDK_ERROR` | Botocore transport/TLS/timeout error (`execution_status: "uncertain; do not automatically replay"`) |
| `INTERNAL_ERROR` | Unexpected failure with private details withheld |
