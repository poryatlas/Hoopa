# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities, credential leaks, or control-API bypass issues through public GitHub issues or pull requests.

Instead, report security issues privately using **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability` on the repository page). Include:

- Affected component or version / commit hash;
- Clear reproduction steps and threat boundaries (e.g., local multi-user host, loopback Control API, config compiler, or route isolation);
- Expected vs. observed behavior.

## Sensitive Data Reminder

When filing normal bug reports or diagnostic issues, **always redact**:

- Subscription URLs, downloaded YAML profiles, and `Subscription-Userinfo` headers;
- Proxy node addresses, UUIDs, passwords, and private keys;
- DingTalk, Feishu, Slack, or custom Webhook tokens and signing secrets;
- Control API tokens or machine-private credentials.
