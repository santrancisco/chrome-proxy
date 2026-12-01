# Chrome Proxy — project notes

Burp-style HTTP history / repeater / AI assistant as a Chrome MV3 extension. Vanilla JS ES modules, **no build step**.
Load via `chrome://extensions` → Developer mode → Load unpacked → this folder.

## Architecture
- `background.js` (service worker, module): owns capture. Attaches `chrome.debugger` (CDP 1.3) to tracked tabs,
  `Network.enable` + `Target.setAutoAttach {flatten, waitForDebuggerOnStart}` so OOPIF iframes/workers are captured
  (child sessions → `{tabId, sessionId}` debuggee; always `Runtime.runIfWaitingForDebugger` in `finally`).
  Merges `requestWillBeSent` + `*ExtraInfo` (raw headers incl. Cookie/Set-Cookie; may arrive in either order → queues).
  Redirect hops become separate entries. Bodies via `Network.getResponseBody` on `loadingFinished`.
- Storage: IndexedDB `chrome-proxy` (`entries`, `bodies` stores, `db.js`). Wiped when `chrome.storage.session`
  lacks `sessionStarted` (= new browser session or extension reload). Settings persist in `chrome.storage.local`.
  Tracked tabs / repeater tabs / paused flag / UI window id live in `chrome.storage.session`.
- Limits: `maxEntries` (oldest dropped), `maxBodyKB` per body (truncate), `maxTotalBodyMB` (evict oldest bodies).
- Capture filters (`common.js exclusionReason`): scope, excluded domains/URL patterns, resource types, extensions.
  Changing settings prunes already-captured entries that no longer match (background `pruneExcluded`).
- Tracking: icon click tracks the active tab as a root + opens UI popup window. Child tabs tracked via
  `tabs.onCreated.openerTabId` and `webNavigation.onCreatedNavigationTarget`. `rootTabId` groups a family.
- UI (`ui.html`/`ui.js`): reads snapshot directly from IndexedDB after asking background to `flush`, then live
  `upsert/removed/cleared/tabs` messages over a `ui` port (buffered until snapshot loaded). Virtualized table.
  `viewer.js` = Raw/Pretty/Headers/Params/Preview/Hex/WS views + per-pane find. `search.js` = query language
  (also used by AI tools). `repeater.js` = raw editor + history, persisted in storage.session.
- Replay (`background.js doReplay`): SW `fetch` with `credentials:'omit'`, `cache:'no-store'`. Forbidden headers
  (Cookie, Origin, Referer, UA, Sec-*) are applied, and auto-added headers the user removed are stripped, via a
  temporary DNR session rule (id 4242, `tabIds:[-1]` + `requestDomains`). Replays are **serialized** so the rule
  only affects one request.
- AI (`ai.js`): raw HTTP (no SDK — no bundler, and must support two providers).
  Anthropic: `POST /v1/messages`, streaming SSE, `anthropic-version: 2026-10-21`, `anthropic-dangerous-direct-browser-access`,
  default model `claude-opus-5-5`, adaptive thinking (`display: summarized`) + `output_config.effort`,
  top-level `cache_control`, `fallbacks:"default"` + beta `server-side-fallback-2026-07-01` (Opus 5.x/Fable 5/Sonnet 5.5),
  tools with `eager_input_streaming` → inputs validated client-side (`validateInput`). Full content blocks
  (thinking+signature) echoed back; after a `fallback` block, model-internal blocks before it are dropped.
  OpenAI: Responses API `POST {region host}/v1/responses` — region select (default **US** `us.api.openai.com`; Daybreak
  keys are region-bound; a 401 "incorrect regional hostname … make your request to X" auto-switches region and retries once),
  default model `gpt-6-sol` + body `access_programs: {cyber: "daybreak_blue"}` (Daybreak select: blue/red/standard/not sent;
  `gpt-daybreak-blue-latest` is a deprecated alias and saved configs are migrated off it; a 400 `invalid_access_program`
  auto-retries with the value named in the error; 403 `access_program_not_enabled` → needs a non-default project key), output items appended to input,
  `function_call_output` results. Every tool call always gets a result (even on Stop).
  Tools: history_overview, search_history, get_entry, grep_traffic, replay_request (approval gate), open_in_repeater.
  Custom gateways: providers `anthropic-gw` (Messages) and `openai-gw` (Chat Completions — default, most gateways — or Responses),
  `cfg.gateways[provider] = {baseUrl, auth: x-api-key|bearer|api-key|none, headers: "Name: value" lines, api}`; keys per provider.
  `gatewayEndpoint` accepts bare host, `…/v1` base, or full endpoint. Gateways get no fallbacks/beta header, no region/Daybreak.
  `postJson`: on 400/422 naming an OPTIONAL_FIELDS entry (thinking, output_config, cache_control, eager_input_streaming,
  reasoning, reasoning_effort, tool_choice, …) drop it, retry, and remember it for the chat (`chat.dropped`). Anthropic gateway
  answering plain JSON instead of SSE is handled. "Test" = GET `<base>/v1/models` → model datalist. http:// to non-localhost is flagged.
  Note: `wsintercept.js` was replaced by `intercept.js` (nav "Intercept", view `#view-intercept`).
  Keys in storage.session by default ("Remember key" → storage.local).

## Binary / compressed request bodies
- CDP `request.postData` is a lossy UTF-8 decode. `applyPostBytes` (background) rebuilds the bytes from
  `postDataEntries` (or `getRequestPostData` with `base64Encoded`); when they aren't valid UTF-8 they're kept as
  `postDataB64` (+ `postDataSize`, `postDataTruncated`, capped at maxBodyKB). `postData` stays as lossy text for search.
- `formatters.js detectCompression` sniffs magic bytes (gzip 1f8b, zstd 28b52ffd, zlib header) and only then falls back to
  Content-Encoding (needed for brotli and raw deflate). Only run on real binary bytes: text like "x^" would look like zlib.
- Viewer shows a Decompressed tab (async view; `Viewer.render` accepts a Promise) for requests, and for binary responses
  that are themselves compressed. AI `get_entry` returns the decompressed body.

## postMessage auditing
- `pmhook.js`: `chromeProxyPostMessageHook` (serialized via toString) injected per debug session (top + iframe child
  sessions) with `Runtime.enable` + `Runtime.addBinding('__cpPM')` + `Page.enable` +
  `Page.addScriptToEvaluateOnNewDocument({runImmediately:true})`. **Both enables are required**: without Runtime.enable
  the binding never appears; without Page.enable the script is silently not injected.
  The hook grabs + deletes the binding, adds a capture-phase window 'message' logger (records sender origin, relation,
  serialized data), hooks `EventTarget.addEventListener` / `onmessage` to record listener source + registration stack,
  and (pmSinks) wraps DOM/JS sinks to flag substrings of recent message data (runtime taint). eval/Function/location are
  NOT wrapped (direct-eval semantics / unforgeable Location) — covered statically.
- Background keeps pm data in memory only (`pmMessages` ≤3000, `pmListeners` ≤1500 deduped by tab|origin|site|src hash,
  `pmFlows` ≤1000); `pmSnapshot` / live `pm` broadcasts / `pmClear` / `pmReplay` (Runtime.evaluate postMessage in the
  frame's own context — event.origin is the frame's origin, meant for verifying data validation).
- `pmanalysis.js`: comment-stripped regex heuristics (no parser). Origin check: none/weak/strict/unknown/source-only;
  intra-function taint from `<param>.data` (+ originalEvent.data, destructuring, assignments); sinks by category; severity.
  `scanScript` statically finds receivers (incl. jQuery .on("message")) and `postMessage(..., "*")` in captured bodies.
- `postmessage.js`: Findings / Listeners / Messages / Script scan views with remediation text. AI tools (read-only):
  `postmessage_overview`, `get_message_listener`.

## Intercept (HTTP + WebSocket) — `intercept.js`
- One queue (Burp-style) for held HTTP requests, HTTP responses and page WebSocket frames; edit / forward / drop,
  "Forward all / Drop all", "Intercept the response" on a held request, "→ Repeater". Match & replace rules for HTTP
  (request: URL + `Name: value` header lines + text body; response: header lines + decoded text body) and WebSocket text frames.
- HTTP (background "HTTP intercept" block): CDP **Fetch** domain on every tracked session (top + child), enabled only while
  needed (`fetchPatterns`: Request stage if request intercept/rules, Response stage if response intercept/rules **or request
  intercept** — needed for "intercept the response"). Unknown sessions get `Fetch.disable` first (releases requests left paused
  by a previous worker instance). Excluded / out-of-scope (`exclusionReason`) traffic is never held or rewritten. URL filter = substring.
  Request edits → `Fetch.continueRequest` (url/method/headers/postData base64; Content-Length + Host dropped). Response edits →
  `Fetch.fulfillRequest` with the **decoded** body, so Content-Encoding/Content-Length/Transfer-Encoding are stripped.
  Drop → `Fetch.failRequest BlockedByClient`. Switching a stage off forwards everything it held unchanged.
  Cookies are attached by Chrome after the Request stage (not visible in the held request).
  State: flags in storage.session `httpIntercept`, rules in storage.local `httpRules`. Messages: httpState/httpSetCfg/
  httpSetRules/httpRelease/interceptReleaseAll; broadcasts httpHeld/httpReleased/httpCfg.

## WebSocket control
- `wshook.js` (binding `__cpWS`) is injected per frame **before** pmhook (so it captures native addEventListener). Wraps the
  WebSocket constructor + `prototype.send`; incoming frames via a listener added in the constructor (runs before page
  listeners) → stopImmediatePropagation + re-dispatch of a new MessageEvent when held/edited. Hold queues per socket/direction
  keep order (a frame waits for all earlier ones). Control object `window[<random name>]` is reported in the `ready` record and
  driven with `Runtime.evaluate` (`wsCall`): cfg/list/send/recv/release/close.
- Background pairs hook sockets with CDP WebSocket entries (same tab/session/URL, ±15 s) → `entry.wsLink`. Frames get
  `n` (per-entry seq) and tags: injected / simulated / edited / rule / dropped (synthetic frames for drops and simulations),
  matched via `wsExpectations` or retro search; `wsRev` bumps on re-tag.
- History "Messages" view (`wsview.js`) renders incrementally (`ctrl.update`) so the composer keeps text/focus; ui.js only
  does a full re-render when non-frame fields change.
- Setting `wsControl` (default on) — applies to tabs attached after saving.
- Only sockets created in a page main world **after** injection are controlled: sockets opened before tracking (reload!) or
  in Web/Shared Workers are not (user reported seeing only a few frames in the WS queue — likely this).
- WS Repeater (`wsrepeater.js`, Repeater tab with `kind:'ws'`): fresh connection opened by the service worker; saved frames
  (imported from the captured socket) can be replayed in order with a delay. **Chrome applies neither DNR nor webRequest to an
  extension's own WebSocket handshake** (verified) → edited Origin/Cookie/headers are NOT applied (server sees the extension
  origin, no cookies); only URL + Sec-WebSocket-Protocol are used, and the UI says so.

## JWT jar — `jwt.js` (decode helpers, shared), background "JWT jar" block, `jarview.js` (modal)
- Jar key = `iss|sub|aud|site` (site = registrable-ish domain of the host, `siteOf`; no PSL, handles `co.uk`-style).
  Two slots per entry: `used` (newest token the app sent in any request header) and `issued` (newest token in a response
  header / text body ≤512 KB). Effective token = `issued` only while newer than `used` AND seen after it; the next real request
  wins again (bounds poisoning by tokens reflected in response content). An older token never replaces a newer one in a slot.
- `jwtLookup(tokens, host)`: only tokens of the **same site** as the request target are substituted (prevents a crafted request
  on an attacker host carrying a forged iss+sub from receiving the real token). Cross-site → `{none, elsewhere}` → Repeater note.
- Repeater `send()` / AI `replayRaw` → `refreshJwts` replaces every occurrence of the old token; note in the response pane.
- Settings `jwtJar` (collect) / `jwtRefresh` (auto-replace), default on. storage.session `jwtJar` (≤300; entries without `site`
  from older versions are dropped). Empty-jar diagnostics `jarDiag`. UI shows "!" when the worker is outdated (`unknown message`:
  refreshing the UI window loads new UI files but the old service worker keeps running until the extension is reloaded).
- Signatures are never verified (decode only).

## Security model (malicious proxied site) — reviewed 2026-12-01
- Extension pages: MV3 CSP `script-src 'self'` (no inline scripts/handlers). All page-derived strings go through `text:` or
  `escapeHtml`; `html:` only for static strings, hljs output, or escaped composites. Keep it that way.
- Response Preview: `<iframe sandbox="" srcdoc>` + a leading CSP meta (`default-src 'none'`, data:/inline only) so previews
  can't run script or load remote resources (tracking pixels). Verified with a control run.
- Copy as cURL quotes the method too (HTTP method tokens may contain `` ` | & $ `` → command injection on paste).
- Hook bindings (`__cpPM`/`__cpWS`) are grabbed + deleted before page scripts (verified unreachable from about:blank iframes);
  background still drops binding payloads > 2 MB. The WS control object on `window` IS discoverable by the page (main world):
  the page can read WS match & replace rules and fake its own WS/pm records — UI warns on the WS rules card. Runtime.evaluate
  only ever targets the reporting context, with JSON-encoded args.
- Auto-tracked child tabs capped at 30 per family (`MAX_FAMILY_TABS`, window.open loops).
- pmanalysis regexes anchored/bounded (were O(n²) on long whitespace / `{`/identifier runs; 30 KB listener source took 1.5 s).
- AI: replays need approval by default (`approveReplays`); system prompt marks traffic as untrusted. Prompt injection from page
  content remains possible if the user clicks "approve all".

## Known limitations
- New child tabs: the very first request can be missed (attach races navigation) → use "Reload tab".
- fetch() hides Set-Cookie from replay responses; unfollowed redirects are opaque (no Location).
- Replays carry `pragma/cache-control: no-cache` (added by `cache:'no-store'` after DNR) and Chrome's `accept-encoding`.
- Chrome's DecompressionStream only does gzip/deflate/deflate-raw (no brotli/zstd) → those show a clear error.
- Binary request bodies can't round-trip through the text Repeater editor.
- postMessage: sends to cross-origin windows can't be hooked at the sender (receiver side is captured in every tracked
  frame); listeners registered before tracking started need a tab reload; framework dispatchers (jQuery) hide the real handler.
- Chrome shows the "started debugging this browser" bar while tracking; cancelling it stops all capture.

## Testing
E2E harness used during development (not in repo): headless Chrome with `--remote-debugging-pipe
--enable-unsafe-extension-debugging`, `Extensions.loadUnpacked`, local echo server, mocked `fetch` for the AI providers.

## Change log
- 2026-11-25: initial build (history, repeater, scope/filters, AI assistant).
  Fixes during testing: replay stripped auto `accept`; sidebar tab counts now refresh live; cURL export grouping.
- 2026-11-25: search covers response bodies by default (toggle state key bumped to `searchOpts.v2`; AI `search_history`
  defaults `include_response_bodies` to true). OpenAI region selector, default US, with auto-switch on regional 401.
- 2026-11-25: Settings tab (renamed from "Scope & Filters") gains a Memory & storage panel: background `stats` message
  (JSON-size estimate of the in-memory index, body bytes, in-flight), UI `performance.memory`, `navigator.storage.estimate()`,
  storage bytes, per-tab breakdown + per-tab Clear. `releaseBuffers` cycles Network.disable/enable on every tab + child
  session (child sessions tracked in `childSessions`) to free Chrome's renderer-side buffers. "Clear everything" = clear
  + releaseBuffers + clearRepeater() + resetChat(); settings/API keys kept.
- 2026-11-25: Daybreak moved from model alias to `access_programs.cyber` (see AI section).
- 2026-11-25: Decompressed view for gzip/deflate request bodies (works without Content-Encoding via magic bytes), Hex view for binary request bodies.
- 2026-11-25: postMessage capture + listener/sink analysis tab. Fixes: analyzer ignores comments; location.href not double-reported.
- 2026-11-25: WebSocket control: send/simulate frames on the page's socket from the History Messages composer, hold/edit/drop
  frames both ways, WS match & replace, WS Repeater tab (plain fresh connection — header edits can't be applied, see above).
- 2026-11-25: HTTP intercept (CDP Fetch) + HTTP match & replace, merged with WS into one Intercept view.
  Fixes during testing: native `append(null)` rendered "null" in editors (use `put`); WS Repeater DNR/webRequest approach removed.
- 2026-11-25: JWT jar + Repeater/AI auto-refresh of expired Bearer JWTs (same iss+sub). Fix: jar "seen" counted each request twice (requestWillBeSent + ExtraInfo).
- 2026-12-01: security review vs malicious proxied sites (see Security model): cURL method quoting, preview CSP, JWT jar site
  partitioning + used/issued slots, binding payload cap, child-tab cap, pmanalysis ReDoS fixes, WS rules visibility warning. README.md added.
- 2026-12-01: custom inference gateways (Anthropic- and OpenAI-compatible), README AI section + images/AI.png.
