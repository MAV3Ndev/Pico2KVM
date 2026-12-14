import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import test from 'node:test';

// Run the actual app handlers with controlled DOM, crypto latency and timers.
const source = (await readFile(new URL('../../web/app.js', import.meta.url), 'utf8'))
  .replace(/^import\s*\{[\s\S]*?\}\s*from '\.\/e2e\.js';\s*/, '');
function app() {
  const elements = new Map();
  function target() {
    const listeners = new Map();
    return {
      value: '', textContent: '', hidden: false, disabled: false,
      classList: { toggle() {} },
      addEventListener(name, fn) { listeners.set(name, fn); },
      fire(name, props = {}) {
        return listeners.get(name)?.({ preventDefault() {}, ...props });
      },
    };
  }
  const document = Object.assign(target(), {
    hidden: false, visibilityState: 'visible',
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, target());
      return elements.get(id);
    },
    querySelectorAll() { return []; },
  });
  const window = target();
  const timers = new Map();
  let timerId = 0;
  const sent = [];
  const context = vm.createContext({
    document, window, Uint8Array, TextDecoder, console,
    localStorage: { getItem() { return null; }, setItem() {} },
    fetch: async () => ({ json: async () => ({ configured: true }) }),
    WebSocket: { OPEN: 1 },
    setTimeout(fn) { timers.set(++timerId, { fn, repeat: false }); return timerId; },
    clearTimeout(id) { timers.delete(id); },
    setInterval(fn) { timers.set(++timerId, { fn, repeat: true }); return timerId; },
    clearInterval(id) { timers.delete(id); },
  });
  vm.runInContext(source, context);
  context.testSocket = { readyState: 1, send(frame) { sent.push(Array.from(frame)); } };
  vm.runInContext(`ws = testSocket; session = { encrypt: async (_dir, report) => report }; onE2EReady();`, context);
  return {
    document, window, sent, context,
    capture: document.getElementById('capture'),
    async flush() {
      // Report sends may append to the chain while another send is in flight.
      for (let i = 0; i < 8; i++) await vm.runInContext('sendChain', context);
    },
    tick() {
      for (const [id, timer] of [...timers]) {
        if (!timer.repeat) timers.delete(id);
        timer.fn();
      }
    },
  };
}
const neutral = (report) => report && report.slice(1).every((v) => v === 0);

test('window blur releases a key even when capture element never blurs', async () => {
  const a = app();
  a.capture.fire('keydown', { code: 'KeyA' });
  await a.flush();
  assert.equal(a.sent.at(-1)[2], 4);
  a.window.fire('blur');
  await a.flush();
  assert.ok(neutral(a.sent.at(-1)), 'remote host must not keep A held after window loses focus');
});

test('hidden page releases all held modifiers and keys', async () => {
  const a = app();
  a.capture.fire('keydown', { code: 'ControlLeft' });
  a.capture.fire('keydown', { code: 'KeyA' });
  a.document.hidden = true;
  a.document.visibilityState = 'hidden';
  a.document.fire('visibilitychange');
  await a.flush();
  assert.ok(neutral(a.sent.at(-1)), 'remote host must receive key-up when the tab is hidden');
});

test('held input renews the device lease; released input never reappears', async () => {
  const a = app();
  a.capture.fire('keydown', { code: 'KeyA' });
  await a.flush();
  const before = a.sent.length;
  a.tick();
  await a.flush();
  assert.ok(a.sent.length > before, 'held key needs an authenticated heartbeat');
  a.capture.fire('keyup', { code: 'KeyA' });
  await a.flush();
  const afterRelease = a.sent.length;
  a.tick();
  await a.flush();
  assert.ok(neutral(a.sent.at(-1)));
  assert.equal(a.sent.length, afterRelease, 'idle input should not keep sending heartbeats');
});

test('encrypt finishing after reconnect cannot send an old press on the new socket', async () => {
  const a = app();
  let finish;
  a.context.delayedEncrypt = () => new Promise((resolve) => { finish = resolve; });
  vm.runInContext('session.encrypt = delayedEncrypt', a.context);
  a.capture.fire('keydown', { code: 'KeyA' });
  await Promise.resolve();
  await Promise.resolve();
  const newSent = [];
  a.context.newSocket = { readyState: 1, send(frame) { newSent.push(Array.from(frame)); } };
  vm.runInContext('setE2EReady(false); ws = newSocket; session = { encrypt: async (_d, r) => r }; onE2EReady();', a.context);
  finish(new Uint8Array([1, 0, 4, 0, 0, 0, 0, 0]));
  await a.flush();
  assert.ok(newSent.every(neutral), 'old session reports must never cross into a new socket');
});
