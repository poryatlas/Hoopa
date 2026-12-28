# Security Policy

## Reporting scope

You can report issues in Hoopa releases and development builds from `main`. Hoopa has no published backport schedule for older versions.

## Reporting a Vulnerability

Keep all details of vulnerabilities, credential leaks and Control API bypasses out of public issues, pull requests and discussions.

If the [Security tab](https://github.com/poryatlas/Hoopa/security) offers **Report a vulnerability**, use that private form. If the button is missing or unavailable, ask a maintainer only how to contact them privately. Wait for a confirmed private channel before sharing any details.

### What to include in a private report

- Affected component, release version or commit hash, and environment.
- Reproduction steps using sanitized test data and the affected boundary (e.g., local multi-user host, loopback Control API, config compiler, or route isolation).
- Expected vs. observed behavior.

## Sensitive Data Reminder

When filing normal bug reports or diagnostic issues, **always redact**:

- Subscription URLs, downloaded YAML profiles, and `Subscription-Userinfo` headers;
- Proxy node addresses, UUIDs, passwords, and private keys;
- DingTalk, Feishu, Slack, or custom Webhook tokens and signing secrets;
- Control API tokens or machine-private credentials.
