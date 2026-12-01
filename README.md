# Chrome Proxy

**A simple Burp-style proxy that lives inside Chrome — with an AI assistant for quick tests and validation.**

![Chrome Proxy capturing a tracked tab: HTTP history, raw request and pretty-printed response](images/proxy.png)

No proxy server, no certificates, no system settings. Click the toolbar icon on any tab and Chrome Proxy starts
recording that tab's traffic (and the tabs it opens) through Chrome's debugger API. Everything is in memory/IndexedDB and is
wiped when the browser restarts.

## What it does

- **HTTP History** — every request/response with raw headers (incl. Cookie / Set-Cookie), Raw / Pretty / Headers / Params /
  Preview / Hex views, gzip/deflate decoding, a search language (`host:api.example.com status:4xx method:POST -type:Script "exact phrase"`)
  and type filters. Covers iframes and workers.
- **Intercept** — hold requests and responses (and WebSocket frames) Burp-style: edit, forward, drop, “intercept the response”,
  plus match & replace rules for either direction.
- **Repeater** — edit any raw request and resend it, with per-tab history, Copy as cURL / fetch / Python, and a WebSocket repeater.
- **JWT jar** — keeps the newest Bearer JWT per user (`iss` + `sub`), so Repeater can swap an expired token in an old request
  for the current one automatically (toggle “Refresh JWT”).
- **postMessage audit** — captures messages and `message` listeners in every frame, flags weak/missing origin checks and data
  reaching DOM/JS sinks, with fix guidance.
- **WebSocket control** — send or simulate frames on the page's own socket, intercept/edit/drop frames, match & replace.
- **AI Assistant** — ask about the captured traffic (“find IDOR candidates”, “why does this request 403?”). It can search
  history, read entries, and replay requests (each replay needs your approval). Supports Anthropic (Claude Opus 5.5 by default)
  and OpenAI. Your API key stays in the browser.
- **Scope & limits** — scope / excluded domains, types and extensions; caps on entries and body storage; memory panel.

## Install

1. Open `chrome://extensions` and turn on **Developer mode**.
2. **Load unpacked** → select this folder.
3. Click the Chrome Proxy icon on the tab you want to inspect. The UI opens in its own window.

Chrome shows a “started debugging this browser” bar while a tab is tracked — that's expected; pressing **Cancel** stops capture.
After pulling an update, press ↻ on the extension card (refreshing the UI window alone doesn't update the background worker).

## Notes

- Only use it on sites and accounts you're allowed to test.
- Replays come from the extension, not the page: the browser hides `Set-Cookie` from replay responses, and the
  WebSocket repeater can't change the handshake's Origin/Cookie headers.
- No build step — plain JavaScript ES modules. Developer notes live in [`CLAUDE.md`](CLAUDE.md).
