# dsh-go-connect-mika

[English](README.md) | [简体中文](README.zh.md)

Share the models your dsh-go host already has with any client on your LAN — Mika, a tablet, a laptop — through one OpenAI-compatible address, and optionally drive Mika's MCP service directly.

## What it does

| Tab | What it does |
|---|---|
| Model access | Runs an OpenAI-compatible proxy that lists the host's models under friendly names and forwards chat requests |
| Providers & models | Choose which providers and which individual models the outside world can see |
| Direct | Talks to Mika's MCP service and registers `mika_ask` / `mika_task` / `mika_phone` as host tools |

The proxy lives inside the dsh-go engine process, so it starts and stops with the engine — no watchdog, no external service.

## Requirements

- The host must already have an OpenAI-compatible gateway (default port 8326). This plugin only forwards; models and quotas come from the host.
- The gateway key is read from `$DSH_HOME/openai-gateway/api-key`. If that file is absent, loopback requests are accepted without a key.
- The Direct tab needs Mika's "Settings → Advanced → Connect to computer" enabled. Default address is `127.0.0.1:8765/mcp`.

## Install

```bash
dsh plugin --profile web add dsh-go-connect-mika
```

Restart the engine; a **Share** action appears above the composer.

## Ports

- Proxy: `8327` by default. If the port is taken it moves to the next free one and writes the actual port back to the config.
- Host gateway: `8326` by default. On start-up the plugin tries the configured value first, then scans `8320–8340` for something that answers `/v1/models`.
- MCP: `8765` by default. Change it in the panel if Mika uses a different port.

## Authentication

- **This device**: send the host gateway key. The gateway key is accepted only from loopback.
- **Other devices**: press **Generate token** in the panel and paste the token into the client's API Key field. Only the SHA-256 of a token is stored, tokens can be revoked per device, and failed authentications are rate limited (20 per 5 minutes).
- Optional: turn on **LAN access** and set a client IP allowlist. Anything outside the list gets a 403.

## Forwarding compatibility

- `developer` role is downgraded to `system` (some upstreams only accept `system`).
- Agnes `max_tokens` is clamped to 65536.
- qoder `RESOURCE_LIMIT` responses are retried twice before the error is passed on.

## License

MIT