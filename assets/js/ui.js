/* Credify Verify: page behaviour. Depends on verify.js. */
(function () {
  'use strict';

  const V = window.CredifyVerify;
  const body = document.body;
  const ROOT = body.dataset.root || './';
  const REGISTRY_URL = ROOT + 'assets/data/trusted_issuers.json';
  const SCAN_SECONDS = 20;

  const $ = (id) => document.getElementById(id);

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function show(value) {
    if (Array.isArray(value)) return value.length ? value.join(', ') : 'None';
    return value === undefined || value === null || value === '' ? 'Not provided' : String(value);
  }

  const ICONS = {
    pass: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M4 10.5l4 4 8-9" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    fail: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 5l10 10M15 5L5 15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>',
    warn: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 5v6M10 14.5v.5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>',
    skip: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 10h10" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>'
  };

  /* ---------- verify and route ---------- */

  async function run(text, source) {
    try {
      const result = await V.verify(text, source, REGISTRY_URL);
      if (!result.ok) {
        V.saveRejection({ reason: result.reason, checks: result.checks, at: new Date().toISOString() });
        location.assign(ROOT + 'pages/rejected.html');
        return;
      }
      V.saveResult(result);
      location.assign(ROOT + 'pages/result.html');
    } catch (err) {
      if (err instanceof V.VerifyError) throw err;
      V.saveRejection({ reason: 'The credential could not be checked.', checks: [], at: new Date().toISOString() });
      location.assign(ROOT + 'pages/rejected.html');
    }
  }

  /* ---------- scan page ---------- */

  function initScan() {
    const startBtn = $('startScan');
    const stopBtn = $('stopScan');
    const video = $('camera');
    const stage = $('stage');
    const status = $('scanStatus');
    const timer = $('scanTimer');
    const bar = $('scanBar');
    const form = $('linkForm');
    const input = $('linkInput');
    const linkError = $('linkError');

    const reader = window.ZXing ? new ZXing.BrowserQRCodeReader() : null;
    let controls = null;
    let tick = null;
    let left = SCAN_SECONDS;

    function say(text, tone) {
      status.textContent = text;
      status.dataset.tone = tone || 'idle';
    }

    function paintTimer() {
      timer.textContent = left + 's left';
      bar.style.transform = 'scaleX(' + left / SCAN_SECONDS + ')';
    }

    function halt() {
      clearInterval(tick);
      tick = null;
      if (controls && controls.stop) { try { controls.stop(); } catch (_) { /* already stopped */ } }
      controls = null;
      const stream = video.srcObject;
      if (stream && stream.getTracks) stream.getTracks().forEach((t) => t.stop());
      video.srcObject = null;
      stage.dataset.live = 'false';
      startBtn.disabled = false;
      stopBtn.disabled = true;
    }

    async function start() {
      if (!reader) {
        say('The scanner failed to load. Check your connection and refresh, or paste the link below.', 'error');
        return;
      }
      if (controls) return;
      startBtn.disabled = true;
      stopBtn.disabled = false;
      say('Starting camera...', 'info');

      const rear = window.matchMedia && matchMedia('(pointer: coarse)').matches;
      const constraints = {
        video: { facingMode: { ideal: rear ? 'environment' : 'user' }, width: { ideal: 1920 }, height: { ideal: 1080 } }
      };
      if ('timeBetweenScansMillis' in reader) reader.timeBetweenScansMillis = 120;

      left = SCAN_SECONDS;
      paintTimer();

      const onResult = async (result) => {
        if (!result || !result.text) return;
        halt();
        say('QR found. Checking...', 'success');
        try {
          await run(result.text, 'camera');
        } catch (err) {
          say(err.message + ' Try again.', 'error');
        }
      };

      try {
        controls = await reader.decodeFromConstraints(constraints, video, onResult);
        stage.dataset.live = 'true';
        say('Hold the QR inside the frame.', 'info');
        tick = setInterval(() => {
          left -= 1;
          paintTimer();
          if (left <= 0) {
            halt();
            say('No QR found. Move closer, raise the screen brightness and try again.', 'error');
          }
        }, 1000);
      } catch (err) {
        halt();
        const denied = err && (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError');
        say(denied
          ? 'Camera access was blocked. Allow it in your browser settings, or paste the link below.'
          : 'The camera could not start. You can paste the verification link below instead.', 'error');
      }
    }

    startBtn.addEventListener('click', start);
    stopBtn.addEventListener('click', () => { halt(); left = SCAN_SECONDS; paintTimer(); say('Camera stopped.', 'idle'); });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      linkError.textContent = '';
      const value = input.value.trim();
      if (!value) { linkError.textContent = 'Paste the verification link first.'; input.focus(); return; }
      try {
        await run(value, 'pasted-link');
      } catch (err) {
        linkError.textContent = err.message;
        input.focus();
      }
    });

    window.addEventListener('pagehide', halt);
    paintTimer();
  }

  /* ---------- result page ---------- */

  function checkRows(checks) {
    return checks.map((c) =>
      '<li class="check" data-status="' + esc(c.status) + '">' +
        '<span class="check-icon">' + (ICONS[c.status] || ICONS.skip) + '</span>' +
        '<span class="check-body"><strong>' + esc(c.label) + '</strong><span>' + esc(c.detail) + '</span></span>' +
      '</li>'
    ).join('');
  }

  function fact(label, value, wide) {
    return '<div class="fact' + (wide ? ' fact-wide' : '') + '"><dt>' + esc(label) + '</dt><dd>' + esc(show(value)) + '</dd></div>';
  }

  function renderResult(r) {
    const d = r.details;
    const expired = Boolean(r.age && r.age.expired);

    let tone = 'ok';
    let title = 'Credential verified';
    let line = 'Signed by ' + r.issuerName + '. Nothing has been altered.';
    if (expired) {
      tone = 'warn';
      title = 'Verified, but the QR is old';
      line = 'The signature is genuine, but this QR is ' + r.age.hours + ' hours old. Ask the holder for a freshly downloaded certificate.';
    }

    const person = r.hasDetails ? '' :
      '<p class="notice">This QR carries no credential details, so only the ID and issuer could be confirmed.</p>';

    const grid = r.hasDetails ? (
      '<section class="panel"><h2>Credential</h2><dl class="facts">' +
        fact('Name', d.name, true) +
        fact('Roll number', d.studentId || d.rollNumber) +
        fact('Degree', d.degree) +
        fact('Department', d.department) +
        fact('Batch', d.batch) +
        fact('Graduation year', d.graduationYear) +
        fact('CGPA', d.cgpa ? d.cgpa + ' / 10' : null) +
        fact('Conduct', d.conduct) +
        fact('Semester and year', d.semester && d.year ? d.semester + ' / ' + d.year : null) +
        fact('Backlog count', d.backlogCount ?? 0) +
        fact('Issue date', d.issueDate) +
        fact('Subjects', d.courses, true) +
        fact('Backlogs', d.backlogs, true) +
        fact('IPFS reference', d.ipfsCid || 'On-chain only', true) +
      '</dl></section>'
    ) : '';

    $('result').innerHTML =
      '<section class="verdict" data-tone="' + tone + '">' +
        '<span class="verdict-icon">' + (tone === 'ok' ? ICONS.pass : ICONS.warn) + '</span>' +
        '<div><h1>' + esc(title) + '</h1><p>' + esc(line) + '</p></div>' +
      '</section>' +
      person +
      '<section class="panel"><h2>Credential ID</h2>' +
        '<div class="id-row"><code id="cid">' + esc(d.cid || r.qr.id) + '</code>' +
        '<button class="btn btn-secondary" id="copyId" type="button">Copy</button></div></section>' +
      grid +
      '<section class="panel"><h2>What was checked</h2><ul class="checks">' + checkRows(r.checks) + '</ul>' +
        '<dl class="facts facts-small">' +
          fact('Issuer', r.issuerName) +
          fact('Algorithm', r.algorithm) +
          fact('Opened from', r.qr.hostListed ? r.qr.host : r.qr.host + ' (not on the known list)') +
          fact('Checked at', new Date(r.verifiedAt).toLocaleString()) +
        '</dl></section>';

    const copy = $('copyId');
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(d.cid || r.qr.id); copy.textContent = 'Copied'; }
      catch (_) { copy.textContent = 'Copy failed'; }
      setTimeout(() => { copy.textContent = 'Copy'; }, 1400);
    });
  }

  function renderEmpty(title, message) {
    $('result').innerHTML =
      '<section class="verdict" data-tone="idle"><div><h1>' + esc(title) + '</h1><p>' + esc(message) + '</p></div></section>';
  }

  async function initResult() {
    const params = new URLSearchParams(location.search);
    if (params.get('id') && params.get('qk')) {
      try {
        const result = await V.verify(location.href, 'direct-link', REGISTRY_URL);
        if (!result.ok) {
          V.saveRejection({ reason: result.reason, checks: result.checks, at: new Date().toISOString() });
          location.replace(ROOT + 'pages/rejected.html');
          return;
        }
        V.saveResult(result);
        renderResult(result);
      } catch (err) {
        renderEmpty('Could not verify', err.message || 'The link could not be read.');
      }
      return;
    }
    const stored = V.loadResult();
    if (stored) renderResult(stored);
    else renderEmpty('Nothing to show yet', 'Scan a credential QR code to see its result here.');
  }

  /* ---------- rejected page ---------- */

  function initRejected() {
    const r = V.loadRejection();
    $('reason').textContent = r && r.reason ? r.reason : 'The credential did not pass verification.';
    if (r && r.checks && r.checks.length) $('rejectedChecks').innerHTML = checkRows(r.checks);
    else $('rejectedChecksWrap').hidden = true;
  }

  /* ---------- boot ---------- */

  const page = body.dataset.page;
  if (page === 'scan') initScan();
  else if (page === 'result') initResult();
  else if (page === 'rejected') initRejected();
})();
