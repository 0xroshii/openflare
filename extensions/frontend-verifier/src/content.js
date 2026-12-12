// Content script: hashes the code this page actually loaded and asks the service
// worker to compare it with the ENS-published build. Runs in an isolated world, so
// page scripts cannot replace fetch() or crypto.subtle for us.
(() => {
  if (window.top !== window || globalThis.__openflareVerifierLoaded) return;
  globalThis.__openflareVerifierLoaded = true;

  const sent = new Set();
  let queue = [];
  let timer = null;
  let stopped = false;
  let observer = null;
  let banner = null;

  function kindFor(url, initiator) {
    const p = url.pathname.toLowerCase();
    if (/\.m?js$/.test(p)) return 'script';
    if (p.endsWith('.css')) return 'style';
    if (p.endsWith('.wasm')) return 'wasm';
    if (p.endsWith('.json')) return 'data';
    if (/\.html?$/.test(p)) return 'html';
    if (initiator === 'script') return 'script';
    return null; // images, fonts, API calls: not code, not checked
  }

  function enqueue(rawUrl, kindHint, initiator) {
    if (stopped) return;
    let url;
    try {
      url = new URL(rawUrl, location.href);
    } catch {
      return;
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return; // data:/blob: come from checked code
    url.hash = '';
    if (sent.has(url.href)) return;
    const kind = kindHint || kindFor(url, initiator);
    if (!kind) return;
    const external = url.origin !== location.origin;
    // Cross-origin data (APIs, token lists) is outside the build by design; only code matters.
    if (external && !['script', 'style', 'wasm'].includes(kind)) return;
    sent.add(url.href);
    queue.push({ url, kind, external });
    clearTimeout(timer);
    timer = setTimeout(flush, 400);
  }

  function hex(buf) {
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // Prefer the exact bytes the browser already has in its HTTP cache. Re-downloading lets a
  // hostile server tell the verifier's request apart from the real one, so it is flagged.
  async function readServed(url) {
    try {
      let res = null;
      let refetched = false;
      try {
        res = await fetch(url, { cache: 'only-if-cached', mode: 'same-origin', credentials: 'same-origin' });
        if (!res.ok) res = null;
      } catch {
        res = null;
      }
      if (!res) {
        refetched = true;
        res = await fetch(url, { cache: 'force-cache', credentials: 'same-origin' });
      }
      if (!res.ok) return { error: `HTTP ${res.status}`, refetched };
      return { sha256: hex(await crypto.subtle.digest('SHA-256', await res.arrayBuffer())), refetched };
    } catch (e) {
      return { error: e.message };
    }
  }

  async function flush() {
    const items = queue;
    queue = [];
    if (!items.length || stopped) return;
    const resources = await Promise.all(
      items.map(async ({ url, kind, external }) => {
        const base = { url: url.href, path: url.pathname, kind, external };
        return external ? base : { ...base, ...(await readServed(url.href)) };
      }),
    );
    let report;
    try {
      report = await chrome.runtime.sendMessage({ type: 'verify', resources });
    } catch {
      return; // extension reloaded or page closing
    }
    if (!report || report.status === 'unwatched' || report.status === 'ignored') {
      stop();
      return;
    }
    if (report.status === 'mismatch') showBanner(report);
  }

  function stop() {
    stopped = true;
    observer?.disconnect();
  }

  function showBanner(report) {
    const bad = report.resources.filter((r) => r.status === 'mismatch' || r.status === 'not-in-build');
    if (!banner) {
      const host = document.createElement('div');
      const root = host.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = `
        .bar { position: fixed; inset: 0 0 auto 0; z-index: 2147483647; background: #b91c1c; color: #fff;
               font: 14px/1.45 system-ui, sans-serif; padding: 12px 16px; box-shadow: 0 2px 12px rgba(0,0,0,.4); }
        strong { font-size: 15px; } ul { margin: 6px 0 0; padding-left: 20px; max-height: 120px; overflow: auto; }
        code { font: 12px ui-monospace, monospace; } button { float: right; background: transparent; color: #fff;
               border: 1px solid #fff; border-radius: 4px; padding: 2px 8px; cursor: pointer; }`;
      const bar = document.createElement('div');
      bar.className = 'bar';
      const close = document.createElement('button');
      close.textContent = 'Dismiss';
      close.addEventListener('click', () => host.remove());
      const title = document.createElement('strong');
      const body = document.createElement('div');
      const list = document.createElement('ul');
      bar.append(close, title, body, list);
      root.append(style, bar);
      document.documentElement.append(host);
      banner = { title, body, list };
    }
    banner.title.textContent = 'This page does not match the build published for ' + report.ensName;
    banner.body.textContent =
      'The code you received differs from what the ENS name points to on-chain. ' +
      'Do not connect your wallet or sign anything here.';
    banner.list.replaceChildren(
      ...bad.map((r) => {
        const li = document.createElement('li');
        const code = document.createElement('code');
        code.textContent = r.path;
        li.append(code, document.createTextNode(` — ${r.status === 'mismatch' ? 'modified' : 'not in the published build'}`));
        return li;
      }),
    );
  }

  // Initial page: the document itself, declared code, and everything already fetched.
  enqueue(location.href, 'document');
  for (const s of document.querySelectorAll('script[src]')) enqueue(s.src, 'script');
  for (const l of document.querySelectorAll('link[href]')) {
    const rel = (l.rel || '').toLowerCase();
    if (rel.includes('stylesheet')) enqueue(l.href, 'style');
    else if (rel.includes('modulepreload')) enqueue(l.href, 'script');
    else if (rel.includes('preload') && (l.as === 'script' || l.as === 'style')) enqueue(l.href, l.as);
  }
  const sw = navigator.serviceWorker?.controller?.scriptURL;
  if (sw) enqueue(sw, 'script'); // a service worker can rewrite every response, so it must be in the build too
  for (const e of performance.getEntriesByType('resource')) enqueue(e.name, null, e.initiatorType);

  // Lazy-loaded chunks arrive later.
  observer = new PerformanceObserver((list) => {
    for (const e of list.getEntries()) enqueue(e.name, null, e.initiatorType);
  });
  observer.observe({ type: 'resource', buffered: false });
})();
