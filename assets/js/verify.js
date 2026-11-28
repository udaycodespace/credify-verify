/* Credify Verify: verification core. No DOM code here. */
(function () {
  'use strict';

  const WINDOW_SECONDS = 48 * 60 * 60;
  const TRUSTED_HOSTS = ['localhost', '127.0.0.1', 'udaycodespace.github.io', 'www.udaycodespace.com'];
  const RESULT_KEY = 'credify_verify_result_v6';
  const REJECT_KEY = 'credify_verify_rejected_v2';

  /* ---------- encoding helpers ---------- */

  function b64urlToBinary(str) {
    const padded = str + '='.repeat((4 - (str.length % 4)) % 4);
    return atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  }

  function b64urlToBytes(str) {
    return Uint8Array.from(b64urlToBinary(str), (c) => c.charCodeAt(0));
  }

  function b64urlToJson(str) {
    return JSON.parse(new TextDecoder().decode(b64urlToBytes(str)));
  }

  function pemToBuffer(pem) {
    const b64 = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\s+/g, '');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  async function sha256Hex(text) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  /* ---------- issuer registry ---------- */

  let issuers = null;

  async function loadIssuers(registryUrl) {
    if (issuers) return issuers;
    const fallback = window.CREDIFY_FALLBACK_ISSUERS || {};
    try {
      const res = await fetch(registryUrl, { cache: 'no-cache' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      issuers = { ...fallback, ...(data.issuers || {}) };
    } catch (_) {
      issuers = { ...fallback };
    }
    return issuers;
  }

  /* ---------- QR payload ---------- */

  class VerifyError extends Error {}

  function parseQr(text) {
    const raw = String(text || '').trim();
    if (!raw) throw new VerifyError('The QR code is empty.');

    let url;
    try {
      url = new URL(raw);
    } catch (_) {
      throw new VerifyError('This QR code is not a Credify verification link.');
    }
    if (!/^https?:$/.test(url.protocol)) {
      throw new VerifyError('This QR code is not a Credify verification link.');
    }

    const id = url.searchParams.get('id');
    const qk = url.searchParams.get('qk');
    if (!id || !qk) throw new VerifyError('The link is missing its credential ID or signature token.');

    const gt = parseInt(url.searchParams.get('gt'), 10);
    return {
      id,
      qk,
      qd: url.searchParams.get('qd'),
      urlGeneratedAt: Number.isFinite(gt) ? gt : null,
      url: url.toString(),
      host: url.hostname.toLowerCase(),
      hostListed: TRUSTED_HOSTS.includes(url.hostname.toLowerCase())
    };
  }

  async function decodeDetails(qd) {
    const bytes = b64urlToBytes(qd);
    const decoder = new TextDecoder('utf-8');

    try {
      const text = decoder.decode(bytes);
      return { text, data: JSON.parse(text) };
    } catch (_) { /* probably gzip */ }

    let text;
    if (typeof DecompressionStream === 'function') {
      const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
      text = decoder.decode(new Uint8Array(await new Response(stream).arrayBuffer()));
    } else if (window.pako) {
      text = window.pako.ungzip(bytes, { to: 'string' });
    } else {
      throw new VerifyError('This browser cannot read the compressed credential details.');
    }
    return { text, data: JSON.parse(text) };
  }

  /* ---------- signature ---------- */

  function saltCandidates(key) {
    const hashBytes = { 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }[key.algorithm.hash.name] || 32;
    const list = [hashBytes];
    const bits = key.algorithm.modulusLength;
    if (Number.isFinite(bits)) {
      const maxSalt = Math.ceil((bits - 1) / 8) - hashBytes - 2;
      if (maxSalt > 0) list.push(maxSalt);
    }
    return [...new Set(list)];
  }

  async function verifySignature(key, signature, input) {
    for (const saltLength of saltCandidates(key)) {
      if (await crypto.subtle.verify({ name: 'RSA-PSS', saltLength }, key, signature, input)) {
        return true;
      }
    }
    return false;
  }

  /* ---------- verification ---------- */

  function check(id, label, status, detail) {
    return { id, label, status, detail };
  }

  async function verify(qrText, source, registryUrl) {
    const qr = parseQr(qrText);
    const registry = await loadIssuers(registryUrl);
    const checks = [];

    const fail = (reason, extra) => ({ ok: false, reason, checks, qr, ...extra });

    const parts = qr.qk.split('.');
    if (parts.length !== 3) {
      checks.push(check('token', 'Token format', 'fail', 'Not a signed token.'));
      return fail('The signature token is in an unsupported format.');
    }
    checks.push(check('token', 'Token format', 'pass', 'Signed token (JWS).'));

    let header, claims;
    try {
      header = b64urlToJson(parts[0]);
      claims = b64urlToJson(parts[1]);
    } catch (_) {
      checks.push(check('issuer', 'Trusted issuer', 'fail', 'Token could not be read.'));
      return fail('The signature token is damaged.');
    }

    const issuer = registry[claims.iss];
    if (!issuer || !issuer.publicKeyPem) {
      checks.push(check('issuer', 'Trusted issuer', 'fail', 'Issuer ' + (claims.iss || 'unknown') + ' is not trusted.'));
      return fail('The issuer of this credential is not on the trusted list.', { issuerId: claims.iss });
    }
    checks.push(check('issuer', 'Trusted issuer', 'pass', issuer.name || claims.iss));

    let validSignature = false;
    try {
      const key = await crypto.subtle.importKey(
        'spki', pemToBuffer(issuer.publicKeyPem), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']
      );
      validSignature = await verifySignature(
        key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])
      );
    } catch (_) {
      validSignature = false;
    }
    if (!validSignature) {
      checks.push(check('signature', 'Issuer signature', 'fail', 'Does not match the issuer key.'));
      return fail('The signature does not match the issuer key. The credential may be forged or altered.', {
        issuerId: claims.iss, issuerName: issuer.name
      });
    }
    checks.push(check('signature', 'Issuer signature', 'pass', 'Valid ' + (header.alg || 'PS256') + ' signature.'));

    if (claims.cid && String(claims.cid) !== String(qr.id)) {
      checks.push(check('id', 'Credential ID', 'fail', 'Link and token name different credentials.'));
      return fail('The credential ID in the link does not match the signed token.', {
        issuerId: claims.iss, issuerName: issuer.name
      });
    }
    checks.push(check('id', 'Credential ID', 'pass', 'Link and token agree.'));

    let details = null;
    if (qr.qd) {
      let decoded;
      try {
        decoded = await decodeDetails(qr.qd);
      } catch (err) {
        checks.push(check('digest', 'Details intact', 'fail', 'Details could not be read.'));
        return fail(err instanceof VerifyError ? err.message : 'The credential details are damaged.', {
          issuerId: claims.iss, issuerName: issuer.name
        });
      }
      if (claims.pd) {
        const digest = await sha256Hex(decoded.text);
        if (digest !== claims.pd) {
          checks.push(check('digest', 'Details intact', 'fail', 'Details differ from what the issuer signed.'));
          return fail('The credential details were changed after signing.', {
            issuerId: claims.iss, issuerName: issuer.name
          });
        }
        checks.push(check('digest', 'Details intact', 'pass', 'Details match the signed digest.'));
      } else {
        checks.push(check('digest', 'Details intact', 'skip', 'The token carries no digest, so details are not bound to the signature.'));
      }
      details = decoded.data;
    } else {
      checks.push(check('digest', 'Details intact', 'skip', 'This QR carries no credential details.'));
    }

    // Prefer a timestamp inside the signed token. The URL value is not signed.
    const signedTime = [claims.gt, claims.iat].find((v) => Number.isFinite(Number(v)));
    const generatedAt = signedTime !== undefined ? Number(signedTime) : qr.urlGeneratedAt;
    const timeSigned = signedTime !== undefined;

    let age = null;
    if (generatedAt) {
      const seconds = Math.floor(Date.now() / 1000) - generatedAt;
      age = { seconds, hours: Math.max(0, Math.floor(seconds / 3600)), expired: seconds > WINDOW_SECONDS, signed: timeSigned };
      checks.push(check(
        'fresh', 'QR freshness',
        age.expired ? 'warn' : 'pass',
        age.expired ? 'Generated ' + age.hours + ' hours ago. The window is 48 hours.' : 'Generated ' + age.hours + ' hours ago.'
      ));
    } else {
      checks.push(check('fresh', 'QR freshness', 'skip', 'No generation time in this QR.'));
    }

    return {
      ok: true,
      checks,
      qr,
      details: details || { cid: qr.id },
      hasDetails: Boolean(details),
      issuerId: claims.iss,
      issuerName: issuer.name || claims.iss,
      algorithm: header.alg || issuer.algorithm || 'PS256',
      age,
      source,
      verifiedAt: new Date().toISOString()
    };
  }

  /* ---------- session storage ---------- */

  function save(key, value) {
    try { sessionStorage.setItem(key, JSON.stringify(value)); } catch (_) { /* private mode */ }
  }

  function load(key) {
    try {
      const raw = sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }

  window.CredifyVerify = {
    verify,
    VerifyError,
    saveResult: (r) => save(RESULT_KEY, r),
    loadResult: () => load(RESULT_KEY),
    saveRejection: (r) => save(REJECT_KEY, r),
    loadRejection: () => load(REJECT_KEY)
  };
})();
