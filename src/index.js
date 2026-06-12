// One-time secret sharing on Cloudflare Workers + KV.
// The plaintext never reaches the server: the browser encrypts with AES-GCM
// and keeps the key in the URL fragment, which is never sent in requests.

const TTL_OPTIONS = { "1h": 3600, "1d": 86400, "3d": 259200, "7d": 604800 };
const MAX_BODY_BYTES = 32 * 1024;

const SECURITY_HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "cache-control": "no-store",
};

function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
  });
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...SECURITY_HEADERS },
  });
}

function newId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/") {
      return html(CREATE_PAGE);
    }

    if (request.method === "POST" && pathname === "/api/secret") {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return json({ error: "Secret too large (32 KB max)." }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return json({ error: "Invalid JSON." }, 400);
      }
      const { ct, iv, ttl } = body;
      if (typeof ct !== "string" || typeof iv !== "string" || !TTL_OPTIONS[ttl]) {
        return json({ error: "Invalid request." }, 400);
      }
      const id = newId();
      await env.SECRETS.put(id, JSON.stringify({ ct, iv }), {
        expirationTtl: TTL_OPTIONS[ttl],
      });
      return json({ id });
    }

    // Burn-on-read: returns the ciphertext exactly once, then deletes it.
    const burnMatch = pathname.match(/^\/api\/secret\/([A-Za-z0-9_-]{16,32})$/);
    if (request.method === "POST" && burnMatch) {
      const id = burnMatch[1];
      const stored = await env.SECRETS.get(id, "json");
      if (!stored) {
        return json({ error: "gone" }, 404);
      }
      await env.SECRETS.delete(id);
      return json(stored);
    }

    if (request.method === "GET" && /^\/s\/[A-Za-z0-9_-]{16,32}$/.test(pathname)) {
      return html(VIEW_PAGE);
    }

    return html("<h1>Not found</h1>", 404);
  },
};

const STYLE = `
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body {
    font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    background: #0f1117; color: #e6e8ee;
    display: flex; justify-content: center; align-items: flex-start;
    min-height: 100vh; margin: 0; padding: 48px 16px;
  }
  main { width: 100%; max-width: 560px; }
  h1 { font-size: 22px; font-weight: 600; margin: 0 0 4px; }
  p.sub { color: #9aa0ae; margin: 0 0 24px; font-size: 14px; }
  textarea, input[type=text] {
    width: 100%; background: #1a1d27; color: inherit;
    border: 1px solid #2c3040; border-radius: 8px;
    padding: 12px; font-size: 15px; font-family: ui-monospace, monospace;
  }
  textarea { min-height: 120px; resize: vertical; }
  textarea:focus, input:focus { outline: none; border-color: #5b6cff; }
  .row { display: flex; gap: 12px; align-items: center; margin: 16px 0; flex-wrap: wrap; }
  select {
    background: #1a1d27; color: inherit; border: 1px solid #2c3040;
    border-radius: 8px; padding: 10px 12px; font-size: 14px;
  }
  button {
    background: #5b6cff; color: #fff; border: none; border-radius: 8px;
    padding: 12px 20px; font-size: 15px; font-weight: 600; cursor: pointer;
  }
  button:hover { background: #4a5af0; }
  button.ghost { background: #2c3040; }
  .card {
    background: #1a1d27; border: 1px solid #2c3040; border-radius: 10px;
    padding: 16px; margin-top: 20px; word-break: break-all;
    font-family: ui-monospace, monospace; font-size: 14px;
  }
  .notice { color: #9aa0ae; font-size: 13px; margin-top: 12px; }
  .error { color: #ff7a7a; }
  pre.secret { white-space: pre-wrap; margin: 0; }
  .hidden { display: none; }
`;

const CRYPTO_JS = `
  const b64u = {
    enc(buf) {
      return btoa(String.fromCharCode(...new Uint8Array(buf)))
        .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
    },
    dec(str) {
      const s = str.replaceAll('-', '+').replaceAll('_', '/');
      const bin = atob(s.padEnd(s.length + (4 - s.length % 4) % 4, '='));
      return Uint8Array.from(bin, c => c.charCodeAt(0));
    },
  };
`;

const CREATE_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Share a secret</title>
<style>${STYLE}</style>
</head>
<body>
<main>
  <h1>Share a secret</h1>
  <p class="sub">Encrypted in your browser. Viewable once, then destroyed.</p>
  <form id="form">
    <textarea id="secret" placeholder="Password or other secret…" required autofocus></textarea>
    <div class="row">
      <label for="ttl">Expires after</label>
      <select id="ttl">
        <option value="1h">1 hour</option>
        <option value="1d" selected>1 day</option>
        <option value="3d">3 days</option>
        <option value="7d">7 days</option>
      </select>
      <button type="submit">Create link</button>
    </div>
  </form>
  <div id="result" class="hidden">
    <div class="card" id="link"></div>
    <div class="row">
      <button id="copy" class="ghost">Copy link</button>
      <button id="another" class="ghost">New secret</button>
    </div>
    <p class="notice">The link works exactly once. The decryption key is in the
    part after <code>#</code> and is never sent to the server.</p>
  </div>
  <p id="error" class="notice error hidden"></p>
</main>
<script>
${CRYPTO_JS}
  const form = document.getElementById('form');
  const errEl = document.getElementById('error');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.classList.add('hidden');
    try {
      const text = document.getElementById('secret').value;
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
      const rawKey = await crypto.subtle.exportKey('raw', key);

      const res = await fetch('/api/secret', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ct: b64u.enc(ct), iv: b64u.enc(iv), ttl: document.getElementById('ttl').value }),
      });
      if (!res.ok) throw new Error((await res.json()).error || 'Server error');
      const { id } = await res.json();

      const link = location.origin + '/s/' + id + '#' + b64u.enc(rawKey);
      document.getElementById('link').textContent = link;
      form.classList.add('hidden');
      document.getElementById('result').classList.remove('hidden');

      document.getElementById('copy').onclick = async (ev) => {
        await navigator.clipboard.writeText(link);
        ev.target.textContent = 'Copied!';
        setTimeout(() => ev.target.textContent = 'Copy link', 1500);
      };
      document.getElementById('another').onclick = () => location.reload();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
</script>
</body>
</html>`;

const VIEW_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Secret</title>
<style>${STYLE}</style>
</head>
<body>
<main>
  <h1>Someone shared a secret with you</h1>
  <p class="sub">It can be viewed exactly once. Once you reveal it, the link stops working.</p>
  <button id="reveal">Reveal secret</button>
  <div id="result" class="card hidden"><pre class="secret" id="secret"></pre></div>
  <div class="row hidden" id="copyrow"><button id="copy" class="ghost">Copy secret</button></div>
  <p id="error" class="notice error hidden"></p>
</main>
<script>
${CRYPTO_JS}
  const errEl = document.getElementById('error');
  function fail(msg) {
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
    document.getElementById('reveal').classList.add('hidden');
  }

  document.getElementById('reveal').addEventListener('click', async () => {
    try {
      const keyB64 = location.hash.slice(1);
      if (!keyB64) return fail('This link is missing its decryption key (the part after #).');
      const id = location.pathname.split('/').pop();

      const res = await fetch('/api/secret/' + id, { method: 'POST' });
      if (res.status === 404) return fail('This secret was already viewed or has expired.');
      if (!res.ok) return fail('Server error — try again.');
      const { ct, iv } = await res.json();

      const key = await crypto.subtle.importKey('raw', b64u.dec(keyB64), 'AES-GCM', false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64u.dec(iv) }, key, b64u.dec(ct));
      const text = new TextDecoder().decode(pt);

      document.getElementById('secret').textContent = text;
      document.getElementById('result').classList.remove('hidden');
      document.getElementById('copyrow').classList.remove('hidden');
      document.getElementById('reveal').classList.add('hidden');

      document.getElementById('copy').onclick = async (ev) => {
        await navigator.clipboard.writeText(text);
        ev.target.textContent = 'Copied!';
        setTimeout(() => ev.target.textContent = 'Copy secret', 1500);
      };
    } catch {
      fail('Could not decrypt — the link may be corrupted.');
    }
  });
</script>
</body>
</html>`;
