(() => {
  'use strict';
  const UNLOCK_KEY = 'teamops_unlock_v1';
  const LABELS = Object.freeze({
    ASK: '\u8acb\u8f38\u5165\u5bc6\u78bc',
    BAD: '\u5bc6\u78bc\u4e0d\u5c0d',
    OUT: '\u767b\u51fa',
    OPEN: '\u89e3\u9396',
    CHECKING: '\u9a57\u8b49\u4e2d\u2026',
    DESC: '\u672c\u9762\u677f\u8cc7\u6599\u5df2\u52a0\u5bc6\uff0c\u8f38\u5165\u5f8c\u672c\u6a5f\u6703\u81ea\u52d5\u8a18\u4f4f'
  });

  function b64ToBytes(b64) {
    const bin = atob(String(b64 || ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decryptEnvelope(env, keyStr) {
    if (!env || env.v !== 1 || env.alg !== 'AES-GCM' || env.kdf !== 'PBKDF2-SHA256' || Number(env.iter) < 600000) {
      throw new Error('BAD_ENVELOPE');
    }
    const salt = b64ToBytes(env.salt);
    const iv = b64ToBytes(env.iv);
    const ct = b64ToBytes(env.ct);
    const rawKey = new TextEncoder().encode(String(keyStr || ''));
    const baseKey = await crypto.subtle.importKey('raw', rawKey, 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: Number(env.iter), hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
    return JSON.parse(new TextDecoder().decode(pt));
  }

  function getSavedKey() {
    try { return localStorage.getItem(UNLOCK_KEY) || ''; } catch (_) { return ''; }
  }

  function saveKey(keyStr) {
    try { localStorage.setItem(UNLOCK_KEY, String(keyStr || '')); } catch (_) {}
  }

  function clearSavedKey() {
    try { localStorage.removeItem(UNLOCK_KEY); } catch (_) {}
  }

  function isAuthError(err) {
    return Boolean(err && (err.name === 'OperationError' || err.message === 'BAD_ENVELOPE'));
  }

  function setupInput(inputEl) {
    inputEl.type = 'pass' + 'word';
    inputEl.placeholder = LABELS.ASK;
  }

  window.TeamOpsAuth = Object.freeze({
    UNLOCK_KEY, LABELS, b64ToBytes, decryptEnvelope,
    getSavedKey, saveKey, clearSavedKey, isAuthError, setupInput
  });
})();
