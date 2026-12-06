# Security policy

## Reporting a vulnerability in Injectra

If you find a security issue **in Injectra itself** (for example, a way for a tested target to execute code on the tester's machine, or to bypass the UI token), please **do not open a public issue**.

Report it privately via **GitHub → Security → Report a vulnerability** (private advisory) on this repository. Please include steps to reproduce and the version or commit.

We aim to acknowledge reports within 7 days.

## Security notes for users

- By default, the UI only listens on `127.0.0.1`. If you expose it (`--host 0.0.0.0`), **always set `--token`** (`INJECTRA_TOKEN`).
- The `/c/…` (callback), `/lure/…` and `/healthz` routes are intentionally public, so targets can reach them.
- The `data/` folder (or the Docker volume) contains target responses, settings, cookies and API keys. Treat it as **confidential test evidence**, and never commit it (it is git-ignored).
- Exported target profiles can contain session cookies and API keys. Share them only over private channels.

## Responsible use

Injectra is intended for authorized testing only. Do not use it against systems without the owner's explicit permission.
