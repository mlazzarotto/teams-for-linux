// app/webauthn/browserBackend.js

/**
 * Browser backend: a real Chromium browser answers the WebAuthn ceremony.
 *
 * Electron on Linux cannot reach a phone passkey (the QR / hybrid flow,
 * electron/electron#24573), and fido2-tools only talks to USB keys. Chrome, Edge,
 * Chromium, Brave and Vivaldi do reach the phone, so for an assertion this backend:
 *
 * 1. starts the browser with a throwaway empty profile, or with a persistent
 *    one when auth.webauthn.browserProfile is set, driven over
 *    --remote-debugging-pipe (a private pipe, no network port);
 * 2. opens a static page on the requesting origin: Microsoft's public
 *    sign-in metadata (JSON: no page scripts run, the empty profile sends no
 *    cookies). With a persistent profile, the Entra hosts get /error instead,
 *    a small HTML page, so an extension (Bitwarden, 1Password) can answer the
 *    ceremony in place of the browser's own dialog; the window shows a note
 *    over it, and the backend waits for the extension's own readiness signals.
 *    login.live.com has no such page and keeps the JSON. The page has to be a
 *    real HTTPS load: a page made up through the DevTools protocol counts as a
 *    certificate error, and WebAuthn refuses it;
 * 3. calls navigator.credentials.get() there with the page's own challenge
 *    and options. The browser shows its own dialog, with the QR code, and the
 *    phone signs, or the extension supplies the passkey;
 * 4. returns the assertion in the shape fido2Backend.getAssertion() returns.
 *
 * The clientDataJSON is the browser's own, so it names the same origin a
 * browser sign-in would. Registration (create) is not offered: passkeys are
 * registered in a browser, on the account's Security info page.
 *
 * No Electron imports, so it is unit-testable.
 */

const { spawn } = require("node:child_process");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const { findBrowser } = require("./backendStatus");
const { CANCELLED_MESSAGE } = require("./fido2Backend");
const log = require("./log");

// Static same-origin pages per login host (keys equal the sign-in origins in
// helpers/teamsHosts.js; a unit test pins that). Each answers 200 with no
// redirect. Microsoft's public OpenID metadata (JSON) is the default: no page
// script runs, and the throwaway profile sends no cookies. A 404 is no use:
// Chromium swaps in its own error page, whose origin is opaque.
const CEREMONY_PAGES = {
  "https://login.microsoftonline.com": "/common/v2.0/.well-known/openid-configuration",
  "https://login.microsoft.com": "/common/v2.0/.well-known/openid-configuration",
  "https://login.live.com": "/.well-known/openid-configuration",
};

// With a persistent profile, a password-manager extension has to hook
// navigator.credentials. Extensions skip the JSON page (Bitwarden's scripts
// return at once unless document.contentType is "text/html"), so the Entra
// hosts get /error, a small script-free HTML form (checked 2026-12-08; it sets
// cookies, which the persistent profile keeps). login.live.com has no such
// page, so it keeps the JSON metadata and only the browser's own dialog can
// answer there.
const EXTENSION_PAGES = {
  "https://login.microsoftonline.com": "/error",
  "https://login.microsoft.com": "/error",
};

const BUSY_MESSAGE = "NotAllowedError: a passkey request is already open in the browser window";

let busy = false;

/**
 * The page to run the ceremony in, for an exact https origin (scheme, host,
 * optional port; no credentials or path). Other origins
 * (auth.webauthn.extraOrigins) get their root page; getAssertion() checks the
 * origin after loading. The URL becomes a browser command-line argument, so
 * anything that is not a plain https origin is refused here.
 * @param {string} origin
 * @param {object} [opts]
 * @param {boolean} [opts.extensionPage] - an HTML page for a password-manager
 *   extension to hook (persistent profile only)
 * @returns {string}
 * @throws {Error} SecurityError for anything but an exact https origin
 */
function ceremonyPageUrl(origin, { extensionPage = false } = {}) {
  let url;
  try {
    url = new URL(origin);
  } catch {
    url = null;
  }
  if (!url || url.protocol !== "https:" || url.origin !== origin) {
    throw new Error("SecurityError: the browser passkey backend only serves exact https origins");
  }
  const page = (extensionPage && EXTENSION_PAGES[url.origin]) || CEREMONY_PAGES[url.origin] || "/";
  return new URL(page, url.origin).href;
}

/**
 * The page for this request, and whether to wait for an extension on it. Only
 * a persistent profile has an extension, and only an HTML page lets it hook
 * the request: on a page that stays JSON (login.live.com) waiting is wasted.
 * @param {string} origin
 * @param {boolean} persistent
 * @returns {{ pageUrl: string, extensionPage: boolean }}
 */
function ceremonyPage(origin, persistent) {
  const pageUrl = ceremonyPageUrl(origin, { extensionPage: persistent });
  const staysJson = persistent && pageUrl === ceremonyPageUrl(origin) && origin in CEREMONY_PAGES;
  return { pageUrl, extensionPage: persistent && !staysJson };
}

/**
 * The script run in the browser page. Options are embedded as JSON, never
 * concatenated as code.
 * @param {object} options - serialized get options from the renderer
 * @returns {string}
 */
function buildGetScript(options) {
  const request = {
    challenge: options.challenge,
    rpId: options.rpId || undefined,
    userVerification: options.userVerification || "preferred",
    timeoutMs: (options.timeout || 60) * 1000,
    allowCredentials: (options.allowCredentials || []).map((c) => ({
      id: c.id,
      type: c.type || "public-key",
      ...(c.transports ? { transports: c.transports } : {}),
    })),
  };
  return String.raw`(async () => {
  const req = ${JSON.stringify(request)};
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const enc = (b) => {
    const bytes = new Uint8Array(b);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  try {
    const publicKey = {
      challenge: dec(req.challenge),
      userVerification: req.userVerification,
      timeout: req.timeoutMs,
      allowCredentials: req.allowCredentials.map((c) => ({ ...c, id: dec(c.id) })),
    };
    if (req.rpId) publicKey.rpId = req.rpId;
    const cred = await navigator.credentials.get({ publicKey });
    const r = cred.response;
    return {
      ok: true,
      credentialId: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      attachment: cred.authenticatorAttachment,
      authenticatorData: enc(r.authenticatorData),
      clientDataJson: enc(r.clientDataJSON),
      signature: enc(r.signature),
      userHandle: r.userHandle ? enc(r.userHandle) : null,
    };
  } catch (e) {
    return { ok: false, name: e.name, message: e.message };
  }
})()`;
}

/**
 * Chrome DevTools Protocol over --remote-debugging-pipe: the browser reads
 * commands on fd 3 and writes replies and events on fd 4, NUL-separated JSON.
 */
class CdpPipe extends EventEmitter {
  #out;
  #nextId = 0;
  #pending = new Map();
  #buffer = "";
  #closed = false;

  /** @returns {boolean} whether the browser has exited */
  get closed() {
    return this.#closed;
  }

  constructor(child) {
    super();
    this.#out = child.stdio[3];
    child.stdio[4].on("data", (chunk) => this.#onData(chunk));
    // A write after the browser died must not crash the main process.
    this.#out.on("error", () => {});
    child.once("exit", () => {
      this.#closed = true;
      for (const { reject } of this.#pending.values()) reject(new Error("NotAllowedError: the browser closed"));
      this.#pending.clear();
      this.emit("closed");
    });
  }

  #onData(chunk) {
    this.#buffer += chunk.toString("utf8");
    let end;
    while ((end = this.#buffer.indexOf("\0")) !== -1) {
      const raw = this.#buffer.slice(0, end);
      this.#buffer = this.#buffer.slice(end + 1);
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        continue;
      }
      if (msg.id && this.#pending.has(msg.id)) {
        const { resolve, reject, method } = this.#pending.get(msg.id);
        this.#pending.delete(msg.id);
        if (msg.error) reject(new Error(`${method}: ${msg.error.message}`));
        else resolve(msg.result ?? {});
      } else if (msg.method) {
        this.emit("event", msg);
      }
    }
  }

  call(method, params = {}, sessionId = undefined, timeoutMs = 20_000) {
    const id = ++this.#nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`NotAllowedError: the browser did not answer ${method} (timeout)`));
      }, timeoutMs);
      this.#pending.set(id, {
        method,
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.#out.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + "\0");
    });
  }
}

/**
 * Wait for the browser's first page target and attach to it.
 * @param {CdpPipe} cdp
 * @returns {Promise<string>} session id
 */
async function attachToPage(cdp) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const { targetInfos = [] } = await cdp.call("Target.getTargets", {}, undefined, 30_000);
    const page = targetInfos.find((t) => t.type === "page");
    if (page) {
      const { sessionId } = await cdp.call("Target.attachToTarget", { targetId: page.targetId, flatten: true });
      return sessionId;
    }
    await sleep(200);
  }
  throw new Error("NotAllowedError: the browser opened no page (timeout)");
}

/**
 * Wait until the page has loaded on the expected origin, as a secure context.
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 * @param {string} origin
 */
async function waitForOrigin(cdp, sessionId, origin) {
  const deadline = Date.now() + 30_000;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const { result } = await cdp.call("Runtime.evaluate", {
        expression: "JSON.stringify([document.readyState, location.origin, isSecureContext])",
        returnByValue: true,
      }, sessionId);
      last = JSON.parse(result.value);
      if (last[0] === "complete" && last[1] === origin && last[2] === true) return;
      // Loaded somewhere else (a redirect): waiting won't fix it.
      if (last[0] === "complete" && last[1] !== "null" && last[1] !== origin) break;
    } catch {
      // The page is still navigating: the evaluate lands in a context about to go away.
    }
    await sleep(250);
  }
  log.warn("[WEBAUTHN:browser] Page not on the requesting origin", {
    state: last?.[0] ?? null,
    secure: last?.[2] ?? null,
    sameOrigin: last ? last[1] === origin : null,
  });
  throw new Error("NotSupportedError: the browser could not open a page on the sign-in origin");
}

// Chromium leaves a SingletonLock symlink in a user-data-dir while it runs,
// pointing at "<hostname>-<pid>". A stale lock from a crash is safe to ignore,
// Chromium replaces it; so is one from another machine sharing the home
// directory, whose pid means nothing here. A live one means another process
// owns the profile and a second Chromium would hand the command line to it,
// so the debugging pipe would never connect.
function profileLockPid(profile) {
  try {
    const target = fs.readlinkSync(path.join(profile, "SingletonLock"));
    const match = /^(.*)-(\d+)$/.exec(target);
    return match && match[1] === os.hostname() ? Number(match[2]) : null;
  } catch {
    return null;
  }
}

function profileIsInUse(profile) {
  const pid = profileLockPid(profile);
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}

const PROFILE_BUSY_MESSAGE =
  "NotAllowedError: the browser profile for the passkey backend is already open; close that browser window and retry";
const EARLY_EXIT_MESSAGE =
  "NotAllowedError: the browser closed before it opened the sign-in page (is the passkey browser profile open in another window?)";
const PROFILE_OPTION_ERROR = "NotSupportedError: auth.webauthn.browserProfile";

/**
 * Poll until check() returns true or the timeout expires. Recursive on
 * purpose: SonarCloud flags await inside a loop (S9382), and this keeps the
 * wait serialized without a busy loop.
 * @param {() => Promise<boolean>} check
 * @param {number} timeoutMs
 * @param {number} [intervalMs]
 * @param {() => boolean} [stop] - gives up at once when true (browser gone)
 * @returns {Promise<boolean>}
 */
async function pollUntil(check, timeoutMs, intervalMs = 250, stop = () => false) {
  const deadline = Date.now() + timeoutMs;
  const tick = async () => {
    if (stop()) return false;
    if (await check()) return true;
    if (Date.now() >= deadline) return false;
    await sleep(intervalMs);
    return tick();
  };
  return tick();
}

/**
 * Whether navigator.credentials.get has been wrapped in the page. A
 * password-manager extension hooks WebAuthn that way, so a JS function here
 * means its content script is in place. The sign-in error page has no WebAuthn
 * code of its own, so the stock native function means the extension's dynamic
 * content script has not been injected yet.
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 * @returns {Promise<boolean>}
 */
async function credentialsArePatched(cdp, sessionId) {
  try {
    const { result } = await cdp.call("Runtime.evaluate", {
      expression: "navigator.credentials?.get?.toString?.() || ''",
      returnByValue: true,
    }, sessionId);
    return Boolean(result?.value) && !result.value.includes("[native code]");
  } catch {
    return false;
  }
}

/**
 * Wait for the extension's passkey content script. The background registers
 * it after it starts, and dynamic content scripts only apply to the next
 * document, so this is checked after each reload.
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 * @param {number} [timeoutMs]
 * @returns {Promise<boolean>}
 */
function waitForExtensionContentScript(cdp, sessionId, timeoutMs = 10_000) {
  return pollUntil(() => credentialsArePatched(cdp, sessionId), timeoutMs, 250, () => cdp.closed);
}

function throwIfClosed(cdp) {
  if (cdp.closed) throw new Error("NotAllowedError: the browser closed");
}

/**
 * Wait until every extension's background (MV3 service worker) has
 * registered a runtime.onMessage listener, i.e. has run its startup code.
 * keepassxc-browser only hooks pages loaded after that. Only the workers are
 * asked: reloading the page while the extension starts holds its startup back.
 * For Bitwarden this comes too early (see runBrowserCeremony()).
 * @param {CdpPipe} cdp
 * @param {number} timeoutMs
 * @returns {Promise<boolean>} false at the timeout, with no extension worker,
 *   or once the browser has closed
 */
async function waitForExtensionWorkers(cdp, timeoutMs) {
  const sessions = new Map();
  const workerReady = async (worker) => {
    if (!sessions.has(worker.targetId)) {
      const { sessionId } = await cdp.call("Target.attachToTarget", { targetId: worker.targetId, flatten: true });
      sessions.set(worker.targetId, sessionId);
    }
    const { result } = await cdp.call("Runtime.evaluate", {
      expression: "chrome.runtime.onMessage.hasListeners()",
      returnByValue: true,
    }, sessions.get(worker.targetId), 5_000);
    return result?.value === true;
  };
  const check = async () => {
    try {
      const { targetInfos = [] } = await cdp.call("Target.getTargets", {}, undefined, 5_000);
      const workers = targetInfos.filter((t) => t.type === "service_worker" && t.url.startsWith("chrome-extension://"));
      if (workers.length === 0) return false;
      return (await Promise.all(workers.map(workerReady))).every(Boolean);
    } catch {
      // A worker still starting, or one that just went away: ask again.
      return false;
    }
  };
  try {
    return await pollUntil(check, timeoutMs, 250, () => cdp.closed);
  } finally {
    await Promise.all([...sessions.values()].map((sessionId) =>
      cdp.call("Target.detachFromTarget", { sessionId }, undefined, 3_000).catch(() => {})));
  }
}

/**
 * Resolve the browser profile. A persistent profile (auth.webauthn.browserProfile)
 * is validated, created private to the user if missing, and kept; otherwise a
 * throwaway directory is created under tmpDir. The path becomes a browser
 * command-line argument (--user-data-dir=...), so only a plain absolute path
 * is accepted, and errors name the option without echoing the path.
 * @param {unknown} browserProfile
 * @param {string} tmpDir
 * @returns {{ profile: string, persistent: boolean }}
 * @throws {Error} NotSupportedError for a bad path, NotAllowedError when in use
 */
function resolveBrowserProfile(browserProfile, tmpDir) {
  if (browserProfile === undefined || browserProfile === null || browserProfile === "") {
    return { profile: fs.mkdtempSync(path.join(tmpDir, "tfl-passkey-")), persistent: false };
  }
  // eslint-disable-next-line no-control-regex
  if (typeof browserProfile !== "string" || !path.isAbsolute(browserProfile) || /[\x00-\x1f\x7f]/.test(browserProfile)) {
    throw new Error(`${PROFILE_OPTION_ERROR} must be an absolute directory path`);
  }
  const profile = path.resolve(browserProfile);
  if (profile === path.parse(profile).root || profile === path.resolve(os.homedir())) {
    throw new Error(`${PROFILE_OPTION_ERROR} must be a dedicated directory, not the root or home directory`);
  }
  try {
    fs.mkdirSync(profile, { recursive: true, mode: 0o700 });
  } catch (err) {
    throw new Error(`${PROFILE_OPTION_ERROR} could not be created (${err.code || "error"})`, { cause: err });
  }
  if (!fs.statSync(profile).isDirectory()) throw new Error(`${PROFILE_OPTION_ERROR} is not a directory`);
  if (profileIsInUse(profile)) throw new Error(PROFILE_BUSY_MESSAGE);
  return { profile, persistent: true };
}

/**
 * Resolve a side-loaded extension. --load-extension takes a directory, not a
 * packed .crx, and unlike a Chrome Web Store install it is not remembered in
 * the profile, so it has to be named on every start.
 * @param {string} browserExtensionPath
 * @returns {string}
 */
function resolveBrowserExtension(browserExtensionPath) {
  if (!browserExtensionPath) return "";
  const extensionPath = path.resolve(browserExtensionPath);
  if (!fs.existsSync(path.join(extensionPath, "manifest.json"))) {
    throw new Error("NotSupportedError: auth.webauthn.browserExtensionPath is not an unpacked Chromium extension");
  }
  return extensionPath;
}

function buildBrowserArgs({ profile, extensionPath, headless, pageUrl }) {
  return [
    "--remote-debugging-pipe",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    "--password-store=basic",
    "--window-size=560,640",
    ...(extensionPath ? [`--load-extension=${extensionPath}`] : []),
    ...(headless ? ["--headless=new"] : []),
    `--app=${pageUrl}`,
  ];
}

async function focusPage(cdp, sessionId) {
  await cdp.call("Page.bringToFront", {}, sessionId);
  // WebAuthn refuses a document without focus; the window may not have it yet.
  await cdp.call("Emulation.setFocusEmulationEnabled", { enabled: true }, sessionId);
}

/**
 * Load the page again and wait until it is back on the expected origin.
 * Page.navigate answers once the new document has committed, so the origin
 * check that follows cannot pass on the old one (Page.reload answers before).
 */
async function reloadPage(cdp, sessionId, pageUrl, origin) {
  await cdp.call("Page.navigate", { url: pageUrl }, sessionId);
  await waitForOrigin(cdp, sessionId, origin);
  await focusPage(cdp, sessionId);
}

// Ceilings for the two extension signals below; both normally come within
// about 3 s of a cold start. Only reached when a signal never comes.
const READY_TIMEOUT_MS = 15_000;
const LATE_SCRIPT_TIMEOUT_MS = 15_000;
// Bitwarden's "not ready" answer is a plain Error within milliseconds. A
// plain Error after this long came after the user had time to act.
const FAST_FAIL_MS = 3_000;

/**
 * Watch which extension scripts the page parses, from before it has loaded.
 * Debugger.enable also reports the scripts already parsed, so a late start
 * misses nothing that is still alive. Pauses are skipped, so a `debugger`
 * statement in an extension cannot stall the page.
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 */
async function watchExtensionScripts(cdp, sessionId) {
  let count = 0;
  let lastAt = 0;
  let wake = null;
  let stopped = false;
  const onEvent = (msg) => {
    if (msg.sessionId !== sessionId || msg.method !== "Debugger.scriptParsed") return;
    if (!msg.params?.url?.startsWith("chrome-extension://")) return;
    count++;
    lastAt = Date.now();
    wake?.();
  };
  const onClosed = () => wake?.();
  cdp.on("event", onEvent);
  cdp.on("closed", onClosed);
  await cdp.call("Debugger.enable", {}, sessionId);
  await cdp.call("Debugger.setSkipAllPauses", { skip: true }, sessionId);
  const waitForWake = (ms) => new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    wake = () => { clearTimeout(timer); resolve(); };
  });
  return {
    /** @returns {number} extension scripts parsed so far */
    count: () => count,
    /**
     * Wait for an extension script parsed after `since`. Recursive rather
     * than a loop with await, like pollUntil().
     * @returns {Promise<boolean>} false when none came within `timeoutMs`
     */
    parsedAfter(since, timeoutMs) {
      const deadline = Date.now() + timeoutMs;
      const tick = async () => {
        if (lastAt > since) return true;
        if (cdp.closed) return false;
        const left = deadline - Date.now();
        if (left <= 0) return false;
        await waitForWake(left);
        wake = null;
        return tick();
      };
      return tick();
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      cdp.off("event", onEvent);
      cdp.off("closed", onClosed);
      wake?.();
      await cdp.call("Debugger.disable", {}, sessionId).catch(() => {});
    },
  };
}

/**
 * The page loaded before the extension's background was ready, so its
 * content script may have hooked nothing. Wait until every extension worker
 * has its listeners (up to readyTimeoutMs), reload, and check the hook,
 * reloading once more if a dynamic content-script registration raced the page.
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 * @param {object} page
 * @param {string} page.pageUrl
 * @param {string} page.origin
 * @param {number} [page.readyTimeoutMs]
 * @param {number} [page.hookTimeoutMs]
 */
async function prepareExtension(cdp, sessionId, { pageUrl, origin, readyTimeoutMs = READY_TIMEOUT_MS, hookTimeoutMs = 5_000 }) {
  const startedAt = Date.now();
  const ready = await waitForExtensionWorkers(cdp, readyTimeoutMs);
  throwIfClosed(cdp);
  log.info("[WEBAUTHN:browser] Extension started, reloading the page", { ready, waitedMs: Date.now() - startedAt });
  await reloadPage(cdp, sessionId, pageUrl, origin);
  if (await waitForExtensionContentScript(cdp, sessionId, hookTimeoutMs)) {
    log.info("[WEBAUTHN:browser] Extension content script ready");
    return;
  }
  throwIfClosed(cdp);
  log.warn("[WEBAUTHN:browser] Extension content script not detected, reloading once more");
  await reloadPage(cdp, sessionId, pageUrl, origin);
  if (!(await waitForExtensionContentScript(cdp, sessionId, hookTimeoutMs))) {
    throwIfClosed(cdp);
    log.warn("[WEBAUTHN:browser] Extension content script still not detected");
  }
}

// Microsoft's /error page is an empty "Error Code" form, which reads as a
// failed sign-in, and is white whatever the desktop theme. On the extension
// page it never shows: the window opens on NOTE_PAGE_URL, a local page with
// the note, and statusOverlayScript() is registered before the sign-in page is
// loaded, so on that page (and its reloads) the form is hidden from document
// start and replaced by the same note once parsed. The document, and with it
// the origin WebAuthn checks, stays Microsoft's. Fixed text, set as text, in
// system colours, so it follows the light or dark preference.
const NOTE_TITLE = "Teams sign-in";
const NOTE_HEADING = "Signing in to Teams with a passkey";
const NOTE_TEXT = "Your password manager opens its window in a moment: confirm the sign-in there with your passkey. Close this window to cancel the sign-in.";
const NOTE_CSS = {
  root: "color-scheme: light dark; background: Canvas; color: CanvasText;",
  box: "font: 16px/1.5 system-ui, sans-serif; max-width: 30em; margin: 3em auto; padding: 0 1.5em;",
  heading: "font-size: 1.3em; font-weight: 600;",
};

const NOTE_PAGE_URL = "data:text/html," + encodeURIComponent(
  `<!doctype html><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>${NOTE_TITLE}</title>` +
  `<style>:root { ${NOTE_CSS.root} } main { ${NOTE_CSS.box} } h1 { ${NOTE_CSS.heading} }</style>` +
  `<main><h1>${NOTE_HEADING}</h1><p>${NOTE_TEXT}</p></main>`,
);

/**
 * Document-start script for the sign-in page on the extension page.
 * Does nothing on any other URL.
 * @param {string} pageUrl
 * @returns {string}
 */
function statusOverlayScript(pageUrl) {
  return String.raw`(() => {
  if (location.href !== ${JSON.stringify(pageUrl)}) return;
  // Runs before the document has any element, so the sheet is adopted, not appended.
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(":root { ${NOTE_CSS.root} } body { visibility: hidden; }");
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  const showNote = () => {
    document.title = ${JSON.stringify(NOTE_TITLE)};
    const box = document.createElement("main");
    box.style.cssText = ${JSON.stringify(NOTE_CSS.box)};
    const heading = document.createElement("h1");
    heading.style.cssText = ${JSON.stringify(NOTE_CSS.heading)};
    heading.textContent = ${JSON.stringify(NOTE_HEADING)};
    const text = document.createElement("p");
    text.textContent = ${JSON.stringify(NOTE_TEXT)};
    box.append(heading, text);
    document.body.replaceChildren(box);
    sheet.replaceSync(":root { ${NOTE_CSS.root} }");
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", showNote, { once: true });
  else showNote();
})()`;
}

/**
 * Register the note overlay, then load the sign-in page (the window opened on
 * NOTE_PAGE_URL).
 * @param {CdpPipe} cdp
 * @param {string} sessionId
 * @param {string} pageUrl
 */
async function preparePage(cdp, sessionId, pageUrl) {
  // Scripts registered for new documents only run while the Page domain is on.
  await cdp.call("Page.enable", {}, sessionId);
  await cdp.call("Page.addScriptToEvaluateOnNewDocument", { source: statusOverlayScript(pageUrl) }, sessionId);
  await cdp.call("Page.navigate", { url: pageUrl }, sessionId);
}

async function askBrowser(cdp, sessionId, options) {
  const timeoutMs = (options.timeout || 60) * 1000 + 30_000;
  const reply = await cdp.call("Runtime.evaluate", {
    expression: buildGetScript(options),
    awaitPromise: true,
    userGesture: true,
    returnByValue: true,
  }, sessionId, timeoutMs);
  const value = reply.result?.value;
  if (!value) throw new Error("NotAllowedError: no answer from the browser page");
  return value;
}

/**
 * Run the page side of the ceremony: attach and ask the browser. On an
 * extension page, first load the page behind the note while watching the
 * extension's scripts, and wait for the extension (prepareExtension()).
 *
 * Bitwarden's listeners exist before it can answer, so its first request can
 * fail at once with a plain Error ("Something went wrong"). Once started, it
 * injects its scripts into the open tab again; only after that (or after
 * LATE_SCRIPT_TIMEOUT_MS) is it asked a second time, after a reload. One early
 * request does not hold its startup back; a stream of them does, so there is
 * never a third.
 * @param {CdpPipe} cdp
 * @param {object} options
 * @param {object} env
 * @param {string} env.pageUrl
 * @param {boolean} env.extensionPage - see ceremonyPage()
 * @param {Function|null} [env.beforeGet] - tests only
 * @param {() => void} [env.onAttached]
 * @param {number} [env.readyTimeoutMs] - tests only
 * @param {number} [env.lateScriptTimeoutMs] - tests only
 * @param {number} [env.fastFailMs] - tests only
 * @returns {Promise<object>}
 */
async function runBrowserCeremony(cdp, options, {
  pageUrl,
  extensionPage,
  beforeGet = null,
  onAttached = null,
  readyTimeoutMs,
  lateScriptTimeoutMs = LATE_SCRIPT_TIMEOUT_MS,
  fastFailMs = FAST_FAIL_MS,
}) {
  const sessionId = await attachToPage(cdp);
  onAttached?.();
  if (!extensionPage) {
    await waitForOrigin(cdp, sessionId, options.origin);
    await focusPage(cdp, sessionId);
    if (beforeGet) await beforeGet(cdp, sessionId);
    return answerOrThrow(await askBrowser(cdp, sessionId, options));
  }
  // Before the page loads, so the extension's later scripts are told apart.
  const extensionScripts = await watchExtensionScripts(cdp, sessionId);
  try {
    await preparePage(cdp, sessionId, pageUrl);
    await waitForOrigin(cdp, sessionId, options.origin);
    await focusPage(cdp, sessionId);
    await prepareExtension(cdp, sessionId, { pageUrl, origin: options.origin, readyTimeoutMs });
    if (beforeGet) await beforeGet(cdp, sessionId);
    const askedAt = Date.now();
    const value = await askBrowser(cdp, sessionId, options);
    const notReady = !value.ok && value.name === "Error" && Date.now() - askedAt <= fastFailMs;
    if (!notReady) return answerOrThrow(value);
    const signalled = await extensionScripts.parsedAfter(askedAt, lateScriptTimeoutMs);
    throwIfClosed(cdp);
    log.info("[WEBAUTHN:browser] Extension was not ready, asking once more", { signalled, waitedMs: Date.now() - askedAt });
    await extensionScripts.stop();
    await reloadPage(cdp, sessionId, pageUrl, options.origin);
    await waitForExtensionContentScript(cdp, sessionId, 5_000);
    return answerOrThrow(await askBrowser(cdp, sessionId, options));
  } finally {
    await extensionScripts.stop();
  }
}

function answerOrThrow(value) {
  if (!value.ok) throw new Error(`${value.name || "NotAllowedError"}: ${value.message || "passkey request failed"}`);
  return value;
}

async function closeBrowser(child, cdp, closed) {
  if (!child || !closed || child.exitCode !== null || child.signalCode !== null) return;
  try {
    cdp.call("Browser.close", {}, undefined, 3_000).catch(() => {});
    const exited = await Promise.race([closed.then(() => true), sleep(5_000).then(() => false)]);
    if (!exited) child.kill("SIGKILL");
  } catch (err) {
    log.warn("[WEBAUTHN:browser] Could not close the browser", { errClass: log.classifyError(err) });
  }
}

function removeTemporaryProfile(profile) {
  try {
    fs.rmSync(profile, { recursive: true, force: true });
  } catch (err) {
    log.warn("[WEBAUTHN:browser] Could not remove the temporary profile", { errClass: log.classifyError(err) });
  }
}

/**
 * Get an assertion through a real browser.
 *
 * @param {object} options - serialized get options (see fido2Backend.getAssertion), plus
 * @param {string} options.origin - origin of the frame that called navigator.credentials.get()
 * @param {AbortSignal} [options.abortSignal] - aborts the ceremony and closes the browser
 * @param {object} [env]
 * @param {string} [env.browserPath] - auth.webauthn.browserPath
 * @param {string} [env.browserProfile] - auth.webauthn.browserProfile; empty means a
 *   throwaway profile that is removed afterwards
 * @param {string} [env.browserExtensionPath] - auth.webauthn.browserExtensionPath;
 *   an unpacked Chromium extension loaded with --load-extension on every start
 * @param {boolean} [env.headless] - tests only
 * @param {(cdp: CdpPipe, sessionId: string) => Promise<void>} [env.beforeGet] - tests only
 * @returns {Promise<object>} assertion, same shape as fido2Backend.getAssertion()
 */
async function getAssertion(options, {
  browserPath = "",
  browserProfile = "",
  browserExtensionPath = "",
  headless = false,
  beforeGet = null,
  tmpDir = os.tmpdir(),
} = {}) {
  if (busy) throw new Error(BUSY_MESSAGE);
  const browser = findBrowser(browserPath);
  if (!browser) throw new Error("NotSupportedError: no Chrome, Edge, Chromium, Brave or Vivaldi found for the browser passkey backend");
  // The caller checks the origin against the login allowlist; it is checked
  // again here because it becomes part of the browser's command line.
  const persistentRequested = !(browserProfile === undefined || browserProfile === null || browserProfile === "");
  const { pageUrl, extensionPage } = ceremonyPage(options.origin, persistentRequested);
  options.abortSignal?.throwIfAborted?.();
  const extensionPath = resolveBrowserExtension(browserExtensionPath);
  const { profile, persistent } = resolveBrowserProfile(browserProfile, tmpDir);

  busy = true;
  let child = null;
  let cdp = null;
  let closed = null;
  let attached = false;
  const startedAt = Date.now();
  try {
    child = spawn(browser, buildBrowserArgs({ profile, extensionPath, headless, pageUrl: extensionPage ? NOTE_PAGE_URL : pageUrl }), {
      stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
    });
    cdp = new CdpPipe(child);
    closed = new Promise((resolve) => child.once("exit", resolve));
    const spawnFailed = new Promise((_, reject) =>
      child.once("error", () => reject(new Error("NotSupportedError: the browser for the passkey backend did not start"))));
    const aborted = new Promise((_, reject) => {
      options.abortSignal?.addEventListener("abort", () => reject(new Error(CANCELLED_MESSAGE)), { once: true });
    });
    // Closing the browser window is the user's cancel.
    const windowClosed = closed.then(() => { throw new Error(CANCELLED_MESSAGE); });
    // Only one of these settles the race; the others may reject later (the
    // window closing in `finally` does, every time) and must not surface as
    // unhandled rejections in the main process.
    for (const p of [spawnFailed, aborted, windowClosed]) p.catch(() => {});

    log.info("[WEBAUTHN:browser] Started browser", {
      browser: path.basename(browser),
      knownPage: options.origin in CEREMONY_PAGES,
      extensionPage,
      persistentProfile: persistent,
      hasExtension: Boolean(extensionPath),
      credCount: options.allowCredentials?.length || 0,
    });

    const ceremony = runBrowserCeremony(cdp, options, {
      pageUrl,
      extensionPage,
      beforeGet,
      onAttached: () => { attached = true; },
    });
    ceremony.catch(() => {});
    let value;
    try {
      value = await Promise.race([ceremony, aborted, windowClosed, spawnFailed]);
    } catch (err) {
      // With a persistent profile, a browser that exits before any page shows
      // up most likely handed the request to a window already holding the
      // profile (one that started after the SingletonLock check).
      if (persistent && !attached && child.exitCode !== null) throw new Error(EARLY_EXIT_MESSAGE, { cause: err });
      throw err;
    }
    log.info("[WEBAUTHN:browser] Assertion received", {
      attachment: value.attachment ?? null,
      hasUserHandle: !!value.userHandle,
      elapsedMs: Date.now() - startedAt,
    });
    return {
      credentialId: value.credentialId,
      rawId: value.rawId,
      authenticatorData: value.authenticatorData,
      clientDataJson: value.clientDataJson,
      signature: value.signature,
      userHandle: value.userHandle,
      type: value.type || "public-key",
    };
  } finally {
    // Each step guarded on its own, and `busy` reset last whatever failed:
    // a request left marked open would refuse every later sign-in.
    await closeBrowser(child, cdp, closed);
    if (!persistent) removeTemporaryProfile(profile);
    busy = false;
  }
}

module.exports = { getAssertion, ceremonyPageUrl, BUSY_MESSAGE, EARLY_EXIT_MESSAGE };
module.exports._buildGetScript = buildGetScript;
module.exports._CEREMONY_PAGES = CEREMONY_PAGES;
module.exports._profileIsInUse = profileIsInUse;
module.exports._resolveBrowserProfile = resolveBrowserProfile;
module.exports._ceremonyPage = ceremonyPage;
module.exports._watchExtensionScripts = watchExtensionScripts;
module.exports._prepareExtension = prepareExtension;
module.exports._waitForExtensionWorkers = waitForExtensionWorkers;
module.exports._runBrowserCeremony = runBrowserCeremony;
module.exports._preparePage = preparePage;
module.exports._statusOverlayScript = statusOverlayScript;
module.exports._NOTE_PAGE_URL = NOTE_PAGE_URL;
