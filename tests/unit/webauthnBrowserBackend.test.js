'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {
  NATIVE_ARG,
  NO_BACKEND_ARG,
  findBrowser,
  backendName,
  rendererArguments,
} = require('../../app/webauthn/backendStatus');
const browserBackend = require('../../app/webauthn/browserBackend');
const { CANCELLED_MESSAGE } = require('../../app/webauthn/fido2Backend');

const b64u = (buf) => Buffer.from(buf).toString('base64url');

function tempBin(names) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tfl-browser-test-'));
  for (const name of names) {
    fs.writeFileSync(path.join(dir, name), '#!/bin/sh\n', { mode: 0o755 });
  }
  return dir;
}

describe('findBrowser', () => {
  it('returns the first known browser on PATH, in order of preference', () => {
    const dir = tempBin(['chromium', 'microsoft-edge-stable']);
    assert.strictEqual(findBrowser('', dir), path.join(dir, 'microsoft-edge-stable'));
  });

  it('finds Brave and Vivaldi when no other browser is installed', () => {
    const brave = tempBin(['brave-browser']);
    assert.strictEqual(findBrowser('', brave), path.join(brave, 'brave-browser'));
    for (const name of ['vivaldi-stable', 'vivaldi']) {
      const dir = tempBin([name]);
      assert.strictEqual(findBrowser('', dir), path.join(dir, name));
    }
  });

  it('looks a configured command name up on PATH', () => {
    const dir = tempBin(['my-chrome']);
    assert.strictEqual(findBrowser('my-chrome', dir), path.join(dir, 'my-chrome'));
  });

  it('takes a configured absolute path only if it is executable', () => {
    const dir = tempBin(['edge']);
    const file = path.join(dir, 'edge');
    assert.strictEqual(findBrowser(file, ''), file);
    fs.chmodSync(file, 0o644);
    assert.strictEqual(findBrowser(file, ''), null);
  });

  it('returns null when nothing is found', () => {
    assert.strictEqual(findBrowser('', tempBin([])), null);
    assert.strictEqual(findBrowser('relative/chrome', tempBin(['chrome'])), null);
  });
});

describe('backendName', () => {
  it('is fido2 unless browser is asked for', () => {
    assert.strictEqual(backendName({}), 'fido2');
    assert.strictEqual(backendName({ auth: { webauthn: { backend: 'other' } } }), 'fido2');
    assert.strictEqual(backendName({ auth: { webauthn: { backend: 'browser' } } }), 'browser');
  });
});

describe('rendererArguments with the browser backend', () => {
  const config = { auth: { webauthn: { enabled: true, backend: 'browser', browserPath: '/x/edge' } } };

  it('leaves the page alone when a browser is found, without needing fido2-tools', () => {
    let asked = null;
    const args = rendererArguments(config, {
      platform: 'linux',
      toolsAvailable: () => false,
      browserAvailable: (p) => { asked = p; return true; },
    });
    assert.deepStrictEqual(args, []);
    assert.strictEqual(asked, '/x/edge');
  });

  it('hides WebAuthn when no browser and no security key are found', () => {
    const args = rendererArguments(config, {
      platform: 'linux',
      toolsAvailable: () => true,
      browserAvailable: () => false,
      fidoDevicePresent: () => false,
      isSnap: false,
    });
    assert.deepStrictEqual(args, [NO_BACKEND_ARG]);
  });

  it('keeps native WebAuthn for a plugged-in key when no browser is found', () => {
    const args = rendererArguments(config, {
      platform: 'linux',
      browserAvailable: () => false,
      fidoDevicePresent: () => true,
      isSnap: false,
    });
    assert.deepStrictEqual(args, [NATIVE_ARG]);
  });

  it('routes to the browser backend even when a security key is plugged in', () => {
    let probed = false;
    const args = rendererArguments(config, {
      platform: 'linux',
      browserAvailable: () => true,
      fidoDevicePresent: () => { probed = true; return true; },
      isSnap: false,
    });
    assert.deepStrictEqual(args, []);
    assert.strictEqual(probed, false);
  });
});

describe('ceremonyPageUrl', () => {
  // The default (throwaway profile, phone passkeys) keeps Microsoft's OpenID
  // metadata JSON: no page script runs, and the empty profile sends no cookies.
  it('uses the OpenID metadata JSON for each Microsoft login host by default', () => {
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.microsoft.com'),
      'https://login.microsoft.com/common/v2.0/.well-known/openid-configuration');
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.microsoftonline.com'),
      'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration');
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.live.com'),
      'https://login.live.com/.well-known/openid-configuration');
  });

  // Extensions only hook HTML pages, so a persistent profile gets /error on the
  // Entra hosts. login.live.com has no such page and keeps the JSON.
  it('uses an HTML page on the Entra hosts for an extension to hook', () => {
    const html = { extensionPage: true };
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.microsoft.com', html), 'https://login.microsoft.com/error');
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.microsoftonline.com', html), 'https://login.microsoftonline.com/error');
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://login.live.com', html),
      'https://login.live.com/.well-known/openid-configuration');
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://sso.example.com', html), 'https://sso.example.com/');
  });

  it('falls back to the root page for other origins', () => {
    assert.strictEqual(browserBackend.ceremonyPageUrl('https://sso.example.com'), 'https://sso.example.com/');
  });

  // The URL becomes a browser command-line argument (--app=...).
  it('refuses anything but an exact https origin', () => {
    for (const bad of ['http://login.microsoft.com', 'https://user@login.microsoft.com', 'https://login.microsoft.com/path',
      'https://login.microsoft.com/', '--headless', 'javascript:alert(1)', 'https://login.microsoft.com ', '', undefined]) {
      assert.throws(() => browserBackend.ceremonyPageUrl(bad), /SecurityError/, String(bad));
      assert.throws(() => browserBackend.ceremonyPageUrl(bad, { extensionPage: true }), /SecurityError/, String(bad));
    }
  });
});

describe('ceremonyPage', () => {
  it('only waits for an extension on a persistent profile with an HTML page', () => {
    assert.deepStrictEqual(browserBackend._ceremonyPage('https://login.microsoft.com', false),
      { pageUrl: 'https://login.microsoft.com/common/v2.0/.well-known/openid-configuration', extensionPage: false });
    assert.deepStrictEqual(browserBackend._ceremonyPage('https://login.microsoft.com', true),
      { pageUrl: 'https://login.microsoft.com/error', extensionPage: true });
    // JSON page: no extension can answer, so no wait and no reload.
    assert.deepStrictEqual(browserBackend._ceremonyPage('https://login.live.com', true),
      { pageUrl: 'https://login.live.com/.well-known/openid-configuration', extensionPage: false });
    assert.deepStrictEqual(browserBackend._ceremonyPage('https://sso.example.com', true),
      { pageUrl: 'https://sso.example.com/', extensionPage: true });
    assert.deepStrictEqual(browserBackend._ceremonyPage('https://sso.example.com', false),
      { pageUrl: 'https://sso.example.com/', extensionPage: false });
  });
});

describe('buildGetScript', () => {
  // Runs the page script against a stub navigator.credentials.get().
  async function run(options, credential) {
    let seen = null;
    const context = vm.createContext({
      atob, btoa, Uint8Array,
      navigator: { credentials: { get: async (o) => { seen = o; if (credential instanceof Error) throw credential; return credential; } } },
    });
    const value = await vm.runInContext(browserBackend._buildGetScript(options), context);
    // Objects made in the sandbox have its prototypes; compare plain copies.
    const plain = (o) => JSON.parse(JSON.stringify(o));
    const seenPlain = seen && { publicKey: { ...plain(seen.publicKey), challenge: seen.publicKey.challenge,
      allowCredentials: seen.publicKey.allowCredentials.map((c) => ({ ...plain(c), id: c.id })) } };
    return { value: plain(value), seen: seenPlain };
  }

  const challenge = b64u(Buffer.from('challenge-bytes'));
  const credId = Buffer.from([1, 2, 3, 250, 251]);
  const credential = {
    id: b64u(credId), rawId: new Uint8Array(credId).buffer, type: 'public-key', authenticatorAttachment: 'cross-platform',
    response: {
      authenticatorData: new Uint8Array([9, 8, 7]).buffer,
      clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
      signature: new Uint8Array([4, 5]).buffer,
      userHandle: new Uint8Array([6]).buffer,
    },
  };

  it('passes challenge, rpId, allowCredentials, userVerification and timeout to the browser', async () => {
    const { seen } = await run({
      challenge, rpId: 'login.microsoft.com', userVerification: 'required', timeout: 90,
      allowCredentials: [{ id: b64u(credId), type: 'public-key', transports: ['hybrid'] }],
    }, credential);
    assert.deepStrictEqual(Buffer.from(seen.publicKey.challenge), Buffer.from('challenge-bytes'));
    assert.strictEqual(seen.publicKey.rpId, 'login.microsoft.com');
    assert.strictEqual(seen.publicKey.userVerification, 'required');
    assert.strictEqual(seen.publicKey.timeout, 90000);
    assert.deepStrictEqual(Buffer.from(seen.publicKey.allowCredentials[0].id), credId);
    assert.deepStrictEqual(seen.publicKey.allowCredentials[0].transports, ['hybrid']);
  });

  it('returns the assertion base64url-encoded, in the fido2Backend shape', async () => {
    const { value } = await run({ challenge, rpId: 'login.microsoft.com' }, credential);
    assert.deepStrictEqual(value, {
      ok: true, credentialId: b64u(credId), rawId: b64u(credId), type: 'public-key', attachment: 'cross-platform',
      authenticatorData: b64u([9, 8, 7]), clientDataJson: b64u(Buffer.from('{"type":"webauthn.get"}')),
      signature: b64u([4, 5]), userHandle: b64u([6]),
    });
  });

  it('reports the browser error by name', async () => {
    const err = Object.assign(new Error('The operation either timed out or was not allowed.'), { name: 'NotAllowedError' });
    const { value } = await run({ challenge }, err);
    assert.deepStrictEqual(value, { ok: false, name: 'NotAllowedError', message: err.message });
  });

  it('embeds options as data, so a hostile value cannot become code', async () => {
    const { seen } = await run({ challenge, rpId: '"); throw 1; ("' }, credential);
    assert.strictEqual(seen.publicKey.rpId, '"); throw 1; ("');
  });
});

describe('persistent browser profile', { skip: process.platform === 'win32' && 'SingletonLock is a POSIX symlink' }, () => {
  const profileDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'tfl-profile-test-'));
  const lockTo = (dir, target) => fs.symlinkSync(target, path.join(dir, 'SingletonLock'));

  it('does not report a profile without a lock as in use', () => {
    assert.strictEqual(browserBackend._profileIsInUse(profileDir()), false);
  });

  it('reports a live lock as in use and a stale one as free', () => {
    const dir = profileDir();
    lockTo(dir, `${os.hostname()}-${process.pid}`);
    assert.strictEqual(browserBackend._profileIsInUse(dir), true);
    fs.unlinkSync(path.join(dir, 'SingletonLock'));
    // Above the kernel's PID_MAX_LIMIT (2^22), so never a live process.
    lockTo(dir, `${os.hostname()}-${2 ** 22 + 1}`);
    assert.strictEqual(browserBackend._profileIsInUse(dir), false);
  });

  // The lock is "<hostname>-<pid>". With a shared home directory, a pid from
  // another machine says nothing about the processes here.
  it('ignores a lock held on another machine', () => {
    const dir = profileDir();
    lockTo(dir, `not-${os.hostname()}-${process.pid}`);
    assert.strictEqual(browserBackend._profileIsInUse(dir), false);
  });

  it('refuses a profile that another browser has open before starting anything, and does not stay busy', async () => {
    const dir = profileDir();
    lockTo(dir, `${os.hostname()}-${process.pid}`);
    const browserPath = path.join(tempBin(['fake-browser']), 'fake-browser');
    for (let i = 0; i < 2; i++) {
      await assert.rejects(
        () => browserBackend.getAssertion(
          { challenge: 'AA', origin: 'https://login.microsoft.com' },
          { browserPath, browserProfile: dir },
        ),
        /already open/,
      );
    }
  });

  // A browser that exits before any page shows up most likely handed the
  // request to a window that opened the profile after the lock check.
  it('keeps the profile and says the browser closed early when it exits before opening a page', async () => {
    const dir = profileDir();
    const marker = path.join(dir, 'marker');
    fs.writeFileSync(marker, 'keep');
    const browserPath = path.join(tempBin(['fake-browser']), 'fake-browser');
    await assert.rejects(
      () => browserBackend.getAssertion(
        { challenge: 'AA', origin: 'https://login.microsoft.com' },
        { browserPath, browserProfile: dir },
      ),
      { message: browserBackend.EARLY_EXIT_MESSAGE },
    );
    assert.strictEqual(fs.existsSync(marker), true);
  });

  it('still deletes the throwaway profile when none is configured', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tfl-throwaway-'));
    const browserPath = path.join(tempBin(['fake-browser']), 'fake-browser');
    await assert.rejects(browserBackend.getAssertion({ challenge: 'AA', origin: 'https://login.microsoft.com' }, { browserPath, tmpDir }));
    assert.deepStrictEqual(fs.readdirSync(tmpDir), []);
  });
});

describe('resolveBrowserProfile', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'tfl-profile-resolve-'));
  const resolve = (dir) => browserBackend._resolveBrowserProfile(dir, base);

  it('creates a missing profile directory, private to the user, and returns it normalized', () => {
    const dir = path.join(base, 'new', 'profile');
    assert.deepStrictEqual(resolve(dir + '/./'), { profile: dir, persistent: true });
    assert.ok(fs.statSync(dir).isDirectory());
    assert.strictEqual(fs.statSync(dir).mode & 0o777, 0o700);
  });

  it('accepts an existing directory as is', () => {
    const dir = fs.mkdtempSync(path.join(base, 'existing-'));
    assert.deepStrictEqual(resolve(dir), { profile: dir, persistent: true });
  });

  // The path becomes a browser command-line argument (--user-data-dir=...),
  // and a browser profile in the home directory would mix with everything else.
  it('refuses relative, ~, control-character, root and home paths, and non-strings', () => {
    for (const bad of ['relative/dir', '~/.local/share/x', './x', `${base}/a\nb`, `${base}/a\0b`, `${base}/a\tb`,
      '/', '//', os.homedir(), `${os.homedir()}/`, 42, {}, ['x'], true]) {
      assert.throws(() => resolve(bad), /NotSupportedError: auth\.webauthn\.browserProfile/, String(bad));
    }
  });

  it('refuses a path that is a file, without echoing the path', () => {
    const file = path.join(base, 'a-file');
    fs.writeFileSync(file, '');
    assert.throws(() => resolve(file), (err) => /NotSupportedError: auth\.webauthn\.browserProfile/.test(err.message)
      && !err.message.includes(base));
  });

  it('creates a throwaway profile when none is configured', () => {
    const { profile, persistent } = resolve('');
    assert.strictEqual(persistent, false);
    assert.ok(profile.startsWith(path.join(base, 'tfl-passkey-')));
  });
});

describe('getAssertion setup failures', () => {
  const browserPath = path.join(tempBin(['fake-browser']), 'fake-browser');

  it('refuses a bad origin before starting anything', async () => {
    await assert.rejects(browserBackend.getAssertion({ challenge: 'AA', origin: '--headless' }, { browserPath }), /SecurityError/);
  });

  it('refuses an extension path without a manifest before starting anything', async () => {
    await assert.rejects(
      () => browserBackend.getAssertion(
        { challenge: 'AA', origin: 'https://login.microsoft.com' },
        { browserPath, browserExtensionPath: path.join(os.tmpdir(), `tfl-no-extension-${process.pid}`) },
      ),
      /not an unpacked Chromium extension/,
    );
  });

  it('does not stay busy when the temporary profile cannot be created', async () => {
    const tmpDir = path.join(os.tmpdir(), 'tfl-no-such-dir-' + process.pid, 'missing');
    const call = () => browserBackend.getAssertion(
      { challenge: 'AA', origin: 'https://login.microsoft.com' }, { browserPath, tmpDir });
    await assert.rejects(call(), { code: 'ENOENT' });
    // Before the fix the second call failed with BUSY_MESSAGE.
    await assert.rejects(call(), { code: 'ENOENT' });
  });
});

// A stand-in for the DevTools pipe: answers the calls the ceremony makes,
// records them, and lets a test send events. `gets` answers successive
// navigator.credentials.get() calls; `hooked` is whether an extension has
// wrapped navigator.credentials.get(); `workers` is the number of extension
// service workers, and `workerReady()` what each reports for
// chrome.runtime.onMessage.hasListeners().
function fakeCdp({ gets = [], hooked = true, workers = 1, workerReady = () => true } = {}) {
  const calls = [];
  const answers = [...gets];
  const listeners = new Set();
  const closedListeners = new Set();
  const workerTargets = Array.from({ length: workers }, (_, i) => (
    { type: 'service_worker', targetId: `w${i}`, url: `chrome-extension://ext${i}/background.js` }));
  return {
    calls,
    closed: false,
    getCount: () => calls.filter((c) => c.method === 'Runtime.evaluate' && c.params.awaitPromise).length,
    emit: (msg) => { for (const l of [...listeners]) l(msg); },
    listenerCount: () => listeners.size,
    on: (name, l) => { if (name === 'event') listeners.add(l); if (name === 'closed') closedListeners.add(l); },
    off: (name, l) => { listeners.delete(l); closedListeners.delete(l); },
    close() { this.closed = true; for (const l of [...closedListeners]) l(); },
    async call(method, params = {}, sessionId) {
      calls.push({ method, params, sessionId });
      if (method === 'Target.getTargets') return { targetInfos: [{ type: 'page', targetId: 't' }, ...workerTargets] };
      if (method === 'Target.attachToTarget') return { sessionId: params.targetId === 't' ? 's' : `sw-${params.targetId}` };
      if (method === 'Runtime.evaluate' && sessionId?.startsWith('sw-')) return { result: { value: workerReady() } };
      if (method === 'Runtime.evaluate' && params.awaitPromise) return { result: { value: answers.shift() } };
      if (method === 'Runtime.evaluate' && params.expression.includes('navigator.credentials')) {
        return { result: { value: hooked ? 'function get(o) { return hook(o); }' : 'function get() { [native code] }' } };
      }
      if (method === 'Runtime.evaluate') {
        return { result: { value: JSON.stringify(['complete', 'https://login.microsoft.com', true]) } };
      }
      return {};
    },
  };
}

const parsed = (url, sessionId = 's') => ({ method: 'Debugger.scriptParsed', sessionId, params: { url } });
const EXT_SCRIPT = 'chrome-extension://nngceckbapebfimnlniiiahkandclblb/content/fido2-page-script.js';

describe('watchExtensionScripts', () => {
  it('counts only extension scripts parsed in its own page', async () => {
    const cdp = fakeCdp();
    const watch = await browserBackend._watchExtensionScripts(cdp, 's');
    cdp.emit(parsed(EXT_SCRIPT));
    cdp.emit(parsed('https://login.microsoft.com/inline.js'));
    cdp.emit(parsed(EXT_SCRIPT, 'other-session'));
    cdp.emit({ method: 'Runtime.consoleAPICalled', sessionId: 's', params: { url: EXT_SCRIPT } });
    assert.strictEqual(watch.count(), 1);
  });

  // An extension's `debugger` statement must not stall the sign-in page.
  it('turns on the debugger for that page with every pause skipped', async () => {
    const cdp = fakeCdp();
    await browserBackend._watchExtensionScripts(cdp, 's');
    assert.deepStrictEqual(cdp.calls.map((c) => [c.method, c.params, c.sessionId]), [
      ['Debugger.enable', {}, 's'],
      ['Debugger.setSkipAllPauses', { skip: true }, 's'],
    ]);
  });

  it('resolves as soon as an extension script is parsed after the given time', async () => {
    const cdp = fakeCdp();
    const watch = await browserBackend._watchExtensionScripts(cdp, 's');
    cdp.emit(parsed(EXT_SCRIPT));
    await new Promise((r) => setTimeout(r, 5));
    const since = Date.now();
    const waiting = watch.parsedAfter(since, 5_000);
    setTimeout(() => cdp.emit(parsed(EXT_SCRIPT)), 10);
    const started = Date.now();
    assert.strictEqual(await waiting, true);
    assert.ok(Date.now() - started < 1_000, 'woken by the event, not the timeout');
  });

  it('does not count scripts parsed before the given time, and gives up at the timeout', async () => {
    const cdp = fakeCdp();
    const watch = await browserBackend._watchExtensionScripts(cdp, 's');
    cdp.emit(parsed(EXT_SCRIPT));
    await new Promise((r) => setTimeout(r, 5));
    assert.strictEqual(await watch.parsedAfter(Date.now(), 30), false);
  });

  it('stops waiting as soon as the browser has closed', async () => {
    const cdp = fakeCdp();
    const watch = await browserBackend._watchExtensionScripts(cdp, 's');
    const waiting = watch.parsedAfter(Date.now(), 60_000);
    cdp.close();
    const started = Date.now();
    assert.strictEqual(await waiting, false);
    assert.ok(Date.now() - started < 1_000);
  });

  it('stops listening and turns the debugger off again', async () => {
    const cdp = fakeCdp();
    const watch = await browserBackend._watchExtensionScripts(cdp, 's');
    await watch.stop();
    assert.strictEqual(cdp.listenerCount(), 0);
    assert.strictEqual(cdp.calls.at(-1).method, 'Debugger.disable');
  });
});

const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));
const navigations = (cdp) => cdp.calls.filter((c) => c.method === 'Page.navigate').map((c) => c.params.url);

describe('waitForExtensionWorkers', () => {
  it('is ready once every extension worker has a message listener', async () => {
    let ready = false;
    const cdp = fakeCdp({ workers: 2, workerReady: () => ready });
    const waiting = browserBackend._waitForExtensionWorkers(cdp, 60_000);
    await tick(300);
    ready = true;
    assert.strictEqual(await waiting, true);
  });

  it('gives up at the timeout, and when there is no extension worker at all', async () => {
    assert.strictEqual(await browserBackend._waitForExtensionWorkers(fakeCdp({ workerReady: () => false }), 50), false);
    assert.strictEqual(await browserBackend._waitForExtensionWorkers(fakeCdp({ workers: 0 }), 50), false);
  });

  it('only asks the workers, never touching the page', async () => {
    const cdp = fakeCdp();
    await browserBackend._waitForExtensionWorkers(cdp, 1_000);
    assert.ok(cdp.calls.every((c) => c.sessionId === undefined || c.sessionId.startsWith('sw-')));
    assert.ok(cdp.calls.some((c) => c.method === 'Runtime.evaluate' && /onMessage\.hasListeners\(\)/.test(c.params.expression)));
  });

  it('stops as soon as the browser has closed', async () => {
    const cdp = fakeCdp({ workerReady: () => false });
    const waiting = browserBackend._waitForExtensionWorkers(cdp, 60_000);
    cdp.close();
    const started = Date.now();
    assert.strictEqual(await waiting, false);
    assert.ok(Date.now() - started < 1_000);
  });
});

describe('prepareExtension', () => {
  const pageUrl = 'https://login.microsoft.com/error';
  const origin = 'https://login.microsoft.com';

  // keepassxc-browser only hooks a page loaded after its background has
  // registered its listeners, and reloading while it starts holds that back:
  // wait without touching the page, then reload once.
  it('reloads only once every extension worker has a message listener', async () => {
    let ready = false;
    const cdp = fakeCdp({ workerReady: () => ready });
    const preparing = browserBackend._prepareExtension(cdp, 's', { pageUrl, origin, readyTimeoutMs: 60_000 });
    await tick(300);
    assert.deepStrictEqual(navigations(cdp), [], 'no reload while the extension starts');
    ready = true;
    await preparing;
    assert.deepStrictEqual(navigations(cdp), [pageUrl]);
  });

  // Page.reload returns before the new document replaces the old one, so a
  // check right after it can pass on the old document. Page.navigate returns
  // once the new one has committed.
  it('reloads with Page.navigate, never Page.reload', async () => {
    const cdp = fakeCdp();
    await browserBackend._prepareExtension(cdp, 's', { pageUrl, origin });
    assert.strictEqual(cdp.calls.filter((c) => c.method === 'Page.reload').length, 0);
    assert.deepStrictEqual(navigations(cdp), [pageUrl]);
  });

  it('reloads anyway when the workers never get ready', async () => {
    const cdp = fakeCdp({ workerReady: () => false });
    await browserBackend._prepareExtension(cdp, 's', { pageUrl, origin, readyTimeoutMs: 50 });
    assert.deepStrictEqual(navigations(cdp), [pageUrl]);
  });

  it('reloads once more when the hook is still missing after the first reload', async () => {
    const cdp = fakeCdp({ hooked: false });
    await browserBackend._prepareExtension(cdp, 's', { pageUrl, origin, hookTimeoutMs: 20 });
    assert.deepStrictEqual(navigations(cdp), [pageUrl, pageUrl]);
  });

  it('stops when the browser has closed instead of carrying on', async () => {
    const cdp = fakeCdp({ workerReady: () => false });
    const preparing = browserBackend._prepareExtension(cdp, 's', { pageUrl, origin, readyTimeoutMs: 60_000 });
    cdp.close();
    await assert.rejects(preparing, /browser closed/);
    assert.deepStrictEqual(navigations(cdp), []);
  });
});

describe('runBrowserCeremony', () => {
  const pageUrl = 'https://login.microsoft.com/error';
  const options = { challenge: 'AA', origin: 'https://login.microsoft.com' };
  const assertion = { ok: true, credentialId: 'id', rawId: 'id', type: 'public-key' };
  // What Bitwarden's page hook answers at once while its background has not
  // finished starting.
  const notReady = { ok: false, name: 'Error', message: 'Something went wrong.' };
  const isGet = (c) => c.method === 'Runtime.evaluate' && c.params.awaitPromise;
  const run = (cdp, extra = {}) => browserBackend._runBrowserCeremony(cdp, options, { pageUrl, extensionPage: true, ...extra });

  it('without an extension page, asks once on the page as loaded, without touching the debugger', async () => {
    const cdp = fakeCdp({ gets: [assertion] });
    const value = await run(cdp, { extensionPage: false });
    assert.strictEqual(value.ok, true);
    assert.strictEqual(cdp.getCount(), 1);
    assert.ok(!cdp.calls.some((c) => /^(Debugger|Page)\.(enable|navigate)$/.test(c.method)));
  });

  it('with an extension page, watches scripts and shows the note before loading the page, then asks once', async () => {
    const cdp = fakeCdp({ gets: [assertion] });
    await run(cdp);
    const order = cdp.calls.map((c) => c.method);
    assert.ok(order.indexOf('Debugger.enable') < order.indexOf('Page.navigate'), 'watching before the page loads');
    assert.ok(order.indexOf('Page.addScriptToEvaluateOnNewDocument') < order.indexOf('Page.navigate'), 'note before the page loads');
    assert.ok(order.lastIndexOf('Page.navigate') < cdp.calls.findIndex(isGet), 'loaded before asking');
    assert.strictEqual(cdp.getCount(), 1);
  });

  // Bitwarden: its listeners exist before it can answer, so the first request
  // fails at once. Once started it injects its scripts into the tab again;
  // only then is it asked a second time.
  it('after a fast plain Error, waits for the extension to inject its scripts again, reloads, and asks once more', async () => {
    const cdp = fakeCdp({ gets: [notReady, assertion] });
    const ceremony = run(cdp, { lateScriptTimeoutMs: 60_000 });
    await tick(300);
    assert.strictEqual(cdp.getCount(), 1, 'one request so far');
    const navigationsBefore = navigations(cdp).length;
    cdp.emit({ method: 'Debugger.scriptParsed', sessionId: 's', params: { url: 'chrome-extension://ext0/content/fido2-page-script.js' } });
    const value = await ceremony;
    assert.strictEqual(value.ok, true);
    assert.strictEqual(cdp.getCount(), 2);
    assert.strictEqual(navigations(cdp).length, navigationsBefore + 1, 'reloaded before the second request');
  });

  it('asks a second time after the timeout even without the signal', async () => {
    const cdp = fakeCdp({ gets: [notReady, assertion] });
    const value = await run(cdp, { lateScriptTimeoutMs: 50 });
    assert.strictEqual(value.ok, true);
    assert.strictEqual(cdp.getCount(), 2);
  });

  it('never asks more than twice', async () => {
    const cdp = fakeCdp({ gets: [notReady, notReady, assertion] });
    await assert.rejects(run(cdp, { lateScriptTimeoutMs: 50 }), { message: 'Error: Something went wrong.' });
    assert.strictEqual(cdp.getCount(), 2);
  });

  it('does not ask again after a WebAuthn error, or after a slow failure', async () => {
    const cancelled = { ok: false, name: 'NotAllowedError', message: 'The operation either timed out or was not allowed.' };
    const named = fakeCdp({ gets: [cancelled, assertion] });
    await assert.rejects(run(named, { lateScriptTimeoutMs: 50 }), /^Error: NotAllowedError/);
    assert.strictEqual(named.getCount(), 1);
    // A plain Error after the user had time to act is a real answer.
    const slow = fakeCdp({ gets: [notReady, assertion] });
    await assert.rejects(run(slow, { lateScriptTimeoutMs: 50, fastFailMs: -1 }), { message: 'Error: Something went wrong.' });
    assert.strictEqual(slow.getCount(), 1);
  });

  it('never asks a second time without an extension page', async () => {
    const cdp = fakeCdp({ gets: [notReady, assertion] });
    await assert.rejects(run(cdp, { extensionPage: false }), { message: 'Error: Something went wrong.' });
    assert.strictEqual(cdp.getCount(), 1);
  });

  // The watch has to stay on during the first request to see the extension's
  // scripts come back after a failure; it is off before the second, and
  // always at the end.
  it('turns the debugger off before the second request, and in any case at the end', async () => {
    const once = fakeCdp({ gets: [assertion] });
    await run(once);
    assert.strictEqual(once.calls.at(-1).method, 'Debugger.disable');
    const twice = fakeCdp({ gets: [notReady, assertion] });
    await run(twice, { lateScriptTimeoutMs: 50 });
    const gets = twice.calls.map((c, i) => (isGet(c) ? i : -1)).filter((i) => i >= 0);
    const disable = twice.calls.findIndex((c) => c.method === 'Debugger.disable');
    assert.ok(gets[0] < disable && disable < gets[1]);
  });

  it('tells the caller once it has attached to a page', async () => {
    const cdp = fakeCdp({ gets: [assertion] });
    let attached = false;
    await run(cdp, { extensionPage: false, onAttached: () => { attached = true; } });
    assert.strictEqual(attached, true);
  });
});

// Microsoft's /error page is an empty "Error Code" form, which reads as a
// failed sign-in, and is white whatever the desktop theme: it must never show.
describe('status note on the extension page', () => {
  const pageUrl = 'https://login.microsoft.com/error';

  it('opens the window on a local note page that follows the system colour scheme', () => {
    const url = browserBackend._NOTE_PAGE_URL;
    assert.match(url, /^data:text\/html,/);
    const html = decodeURIComponent(url.slice('data:text/html,'.length));
    assert.match(html, /<meta name="color-scheme" content="light dark">/);
    assert.match(html, /passkey/i);
    assert.doesNotMatch(html, /<script|https?:/i);
  });

  it('registers the overlay before navigating to the sign-in page', async () => {
    const calls = [];
    const cdp = { call: async (method, params, sessionId) => { calls.push({ method, params, sessionId }); return {}; } };
    await browserBackend._preparePage(cdp, 's', pageUrl);
    assert.deepStrictEqual(calls.map((c) => c.method), ['Page.enable', 'Page.addScriptToEvaluateOnNewDocument', 'Page.navigate']);
    assert.strictEqual(calls[1].params.source, browserBackend._statusOverlayScript(pageUrl));
    assert.deepStrictEqual(calls[2].params, { url: pageUrl });
    assert.ok(calls.every((c) => c.sessionId === 's'));
  });

  it('only touches the sign-in page itself, using text, not markup', () => {
    const script = browserBackend._statusOverlayScript(pageUrl);
    assert.ok(script.includes(JSON.stringify(pageUrl)), 'guarded by the exact page URL');
    assert.match(script, /passkey/i);
    assert.match(script, /color-scheme: light dark/);
    assert.match(script, /Canvas/);
    assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|#[0-9a-f]{3,6}\b/i);
  });

  it('hides the page at document start and shows the note once it has loaded', () => {
    let onReady = null;
    class CSSStyleSheet { replaceSync(css) { this.css = css; } }
    const body = { replaceChildren: (...nodes) => { body.children = nodes; } };
    const make = (tag) => ({ tag, style: {}, textContent: '', append(...n) { this.children = n; } });
    const document = {
      readyState: 'loading',
      title: '',
      body,
      documentElement: null, // nothing is parsed yet at document start
      adoptedStyleSheets: [],
      createElement: make,
      addEventListener: (name, fn) => { if (name === 'DOMContentLoaded') onReady = fn; },
    };
    vm.runInNewContext(browserBackend._statusOverlayScript(pageUrl), { document, location: { href: pageUrl }, CSSStyleSheet });
    assert.strictEqual(document.adoptedStyleSheets.length, 1);
    assert.match(document.adoptedStyleSheets[0].css, /visibility: hidden/);
    onReady();
    assert.doesNotMatch(document.adoptedStyleSheets[0].css, /visibility: hidden/);
    assert.strictEqual(body.children.length, 1);
    assert.match(JSON.stringify(body.children), /Signing in to Teams with a passkey/);
    assert.strictEqual(document.title, 'Teams sign-in');

    const other = { adoptedStyleSheets: [], addEventListener: () => assert.fail('touched another page') };
    vm.runInNewContext(browserBackend._statusOverlayScript(pageUrl), { document: other, location: { href: 'https://login.microsoft.com/other' }, CSSStyleSheet });
    assert.strictEqual(other.adoptedStyleSheets.length, 0);
  });
});

// The real thing: a headless browser, Microsoft's real page (network needed),
// and a DevTools virtual authenticator holding a passkey for
// login.microsoft.com. Opt-in, since it needs a browser and the network:
//   WEBAUTHN_BROWSER_IT=1 node --test tests/unit/webauthnBrowserBackend.test.js
// A virtual authenticator skips Chromium's TLS check, so this proves the
// plumbing and the response shape, not that a real page passes that check.
const integration = process.env.WEBAUTHN_BROWSER_IT === '1' && findBrowser(process.env.WEBAUTHN_BROWSER || '');

describe('getAssertion against a real browser', { skip: !integration && 'set WEBAUTHN_BROWSER_IT=1 (needs Chrome/Edge and the network)' }, () => {
  const rpId = 'login.microsoft.com';
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credId = crypto.randomBytes(16);
  const userHandle = Buffer.from('user-1');

  const addVirtualPasskey = async (cdp, sessionId) => {
    await cdp.call('WebAuthn.enable', {}, sessionId);
    const { authenticatorId } = await cdp.call('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true },
    }, sessionId);
    await cdp.call('WebAuthn.addCredential', {
      authenticatorId,
      credential: { credentialId: credId.toString('base64'), isResidentCredential: true, rpId,
        privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
        userHandle: userHandle.toString('base64'), signCount: 0 },
    }, sessionId);
  };

  it('returns an assertion that verifies against the passkey, for the requesting origin', async () => {
    const challenge = b64u(crypto.randomBytes(32));
    const result = await browserBackend.getAssertion(
      { challenge, rpId, origin: 'https://login.microsoft.com', userVerification: 'required', timeout: 30 },
      { browserPath: process.env.WEBAUTHN_BROWSER || '', headless: true, beforeGet: addVirtualPasskey },
    );
    const clientData = JSON.parse(Buffer.from(result.clientDataJson, 'base64url'));
    assert.strictEqual(clientData.type, 'webauthn.get');
    assert.strictEqual(clientData.challenge, challenge);
    assert.strictEqual(clientData.origin, 'https://login.microsoft.com');
    const authData = Buffer.from(result.authenticatorData, 'base64url');
    assert.deepStrictEqual(authData.subarray(0, 32), crypto.createHash('sha256').update(rpId).digest());
    assert.strictEqual(result.credentialId, b64u(credId));
    assert.strictEqual(result.userHandle, b64u(userHandle));
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(Buffer.from(result.clientDataJson, 'base64url')).digest()]);
    assert.ok(crypto.verify('sha256', signed, publicKey, Buffer.from(result.signature, 'base64url')), 'signature verifies');
  });

  it('cancels when the request is aborted, and closes the browser', async () => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 3000);
    // No virtual authenticator: the request would wait for the timeout.
    await assert.rejects(
      browserBackend.getAssertion(
        { challenge: b64u(crypto.randomBytes(32)), rpId, origin: 'https://login.microsoft.com', timeout: 60, abortSignal: controller.signal },
        { browserPath: process.env.WEBAUTHN_BROWSER || '', headless: true },
      ),
      { message: CANCELLED_MESSAGE },
    );
  });

  it('refuses a second request while one is open', async () => {
    const controller = new AbortController();
    const first = browserBackend.getAssertion(
      { challenge: b64u(crypto.randomBytes(32)), rpId, origin: 'https://login.microsoft.com', timeout: 60, abortSignal: controller.signal },
      { browserPath: process.env.WEBAUTHN_BROWSER || '', headless: true },
    );
    await assert.rejects(
      browserBackend.getAssertion({ challenge: 'AA', rpId, origin: 'https://login.microsoft.com' }, { headless: true }),
      { message: browserBackend.BUSY_MESSAGE },
    );
    controller.abort();
    await assert.rejects(first, { message: CANCELLED_MESSAGE });
  });
});
