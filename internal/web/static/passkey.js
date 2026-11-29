// パスキー（WebAuthn）の画面の部品（aka-ossbss の設計概要 §5.3。手順 ③）。
// ブラウザーの navigator.credentials を呼び、サーバーの口（…/begin・…/finish）と JSON でやりとりする。
// ブラウザーが対応していなければ、data-passkey の部分を出さない（LI3-2）。インラインのスクリプトは使わない（CSP は変えない）。
(() => {
  'use strict';

  const supported = typeof window.PublicKeyCredential === 'function' && !!navigator.credentials &&
    typeof navigator.credentials.create === 'function' && typeof navigator.credentials.get === 'function' &&
    typeof window.fetch === 'function';

  // base64url（パディングなし）と ArrayBuffer の変換。
  const b64u = {
    enc(buf) {
      const bytes = new Uint8Array(buf);
      let s = '';
      for (const b of bytes) s += String.fromCharCode(b);
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    dec(str) {
      const s = str.replace(/-/g, '+').replace(/_/g, '/');
      const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    },
  };

  // ブラウザーの誤り（DOMException の name）を、利用者に見せる文に引き直す（設計概要 §5.3）。
  function browserMessage(e, kind) {
    switch (e && e.name) {
      case 'NotAllowedError':
        return kind === 'create'
          ? 'パスキーを作れませんでした。取り消したか、時間が切れたか、この端末では本人確認（PIN や指紋・顔）を使えません。'
          : 'パスキーを使えませんでした。取り消したか、時間が切れたか、このアカウントのパスキーが見つかりませんでした。';
      case 'InvalidStateError':
        return 'この端末（認証器）には、このアカウントのパスキーがもう登録されています。';
      case 'SecurityError':
        return 'このアドレスではパスキーを使えません。案内された URL で開き直してください。';
      case 'AbortError':
        return '取り消しました。';
      case 'NotSupportedError':
        return 'この端末では、求める形のパスキーを作れません。';
      default:
        return 'パスキーの操作に失敗しました。もう一度お試しください。';
    }
  }

  function creationOptions(pk) {
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseCreationOptionsFromJSON(pk);
    }
    const o = { ...pk, challenge: b64u.dec(pk.challenge), user: { ...pk.user, id: b64u.dec(pk.user.id) } };
    o.excludeCredentials = (pk.excludeCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }));
    return o;
  }

  function requestOptions(pk) {
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseRequestOptionsFromJSON(pk);
    }
    const o = { ...pk, challenge: b64u.dec(pk.challenge) };
    o.allowCredentials = (pk.allowCredentials || []).map(c => ({ ...c, id: b64u.dec(c.id) }));
    return o;
  }

  // 作られた・使われた資格情報を、サーバーが読む JSON にする。
  function credentialJSON(c) {
    const r = c.response;
    const out = {
      id: c.id,
      rawId: b64u.enc(c.rawId),
      type: c.type,
      authenticatorAttachment: c.authenticatorAttachment || undefined,
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
      response: { clientDataJSON: b64u.enc(r.clientDataJSON) },
    };
    if (r.attestationObject) {
      out.response.attestationObject = b64u.enc(r.attestationObject);
      out.response.transports = r.getTransports ? r.getTransports() : [];
    } else {
      out.response.authenticatorData = b64u.enc(r.authenticatorData);
      out.response.signature = b64u.enc(r.signature);
      if (r.userHandle && r.userHandle.byteLength) out.response.userHandle = b64u.enc(r.userHandle);
    }
    return out;
  }

  async function post(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
    });
    let data = null;
    if ((res.headers.get('Content-Type') || '').startsWith('application/json')) {
      try { data = await res.json(); } catch { data = null; }
    }
    return { ok: res.ok, status: res.status, data };
  }

  // reply は、サーバーの応答に移る先があれば移り、なければ誤りの文を返す。
  function reply(r) {
    if (r.data && r.data.redirect) {
      window.location.assign(r.data.redirect);
      return null;
    }
    if (r.data && r.data.error) return r.data.error;
    return r.status === 401 || r.status === 403
      ? '時間が経ちました。画面を開き直してから、もう一度お試しください。'
      : 'パスキーの操作に失敗しました。もう一度お試しください。';
  }

  // run は、1 回の儀式（begin → ブラウザー → finish）を行う。kind は create（登録）か get（ログイン）。
  async function run(base, kind, beginBody, ui) {
    ui.busy(true);
    ui.show('');
    try {
      const begin = await post(base + '/begin', beginBody);
      if (!begin.ok || !begin.data || !begin.data.publicKey) {
        const msg = reply(begin);
        if (msg) ui.show(msg);
        return;
      }
      let cred;
      try {
        cred = kind === 'create'
          ? await navigator.credentials.create({ publicKey: creationOptions(begin.data.publicKey) })
          : await navigator.credentials.get({ publicKey: requestOptions(begin.data.publicKey) });
      } catch (e) {
        ui.show(browserMessage(e, kind));
        return;
      }
      if (!cred) {
        ui.show(browserMessage(null, kind));
        return;
      }
      const msg = reply(await post(base + '/finish', credentialJSON(cred)));
      if (msg) ui.show(msg);
    } catch {
      ui.show('サーバーとやりとりできませんでした。しばらくしてからお試しください。');
    } finally {
      ui.busy(false);
    }
  }

  function uiFor(root, controls) {
    const box = root.querySelector('[data-passkey-error]');
    return {
      show(msg) {
        if (!box) return;
        box.hidden = !msg;
        const span = box.querySelector('span') || box;
        span.textContent = msg;
      },
      busy(on) {
        for (const c of controls) c.disabled = on;
      },
    };
  }

  // 消したパスキーを、対応するブラウザーでは認証器の側にも知らせる（Signal API。設計概要 §5.3）。
  function signal() {
    for (const el of document.querySelectorAll('[data-passkey-signal]')) {
      if (typeof PublicKeyCredential.signalUnknownCredential !== 'function') return;
      try {
        PublicKeyCredential.signalUnknownCredential(JSON.parse(el.dataset.passkeySignal)).catch(() => {});
      } catch { /* 知らせられなくても、サーバーの側では消えている */ }
    }
  }

  function init() {
    if (!supported) return;
    signal();
    for (const el of document.querySelectorAll('[data-passkey]')) el.hidden = false;

    for (const btn of document.querySelectorAll('[data-passkey-login]')) {
      const root = btn.closest('[data-passkey]') || document;
      const ui = uiFor(root, [btn]);
      btn.addEventListener('click', () => {
        run(btn.dataset.passkeyLogin, 'get', { next: btn.dataset.next || '' }, ui);
      });
    }

    for (const form of document.querySelectorAll('form[data-passkey-enroll]')) {
      const root = form.closest('[data-passkey]') || document;
      const ui = uiFor(root, form.querySelectorAll('button, input'));
      form.addEventListener('submit', ev => {
        ev.preventDefault();
        const name = form.elements.namedItem('name');
        run(form.dataset.passkeyEnroll, 'create', { name: name ? name.value : '' }, ui);
      });
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
