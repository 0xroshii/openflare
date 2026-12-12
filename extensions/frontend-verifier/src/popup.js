const HEADLINES = {
  verified: ['Matches its on-chain build', 'Every checked file is byte-identical to the IPFS build the ENS name points to.'],
  warning: ['Matches, but loads outside code', 'Files from the build match, but some code comes from other origins.'],
  unverifiable: ['Could not verify', 'The check did not complete. This is not proof of tampering.'],
  mismatch: ['DOES NOT MATCH its on-chain build', 'Do not connect your wallet or sign anything on this page.'],
};

const LABELS = {
  match: '✓ match',
  mismatch: '✗ modified',
  'not-in-build': '✗ not in build',
  external: '! other origin',
  unverifiable: '? unverified',
  unsupported: '? unsupported',
};

const $ = (id) => document.getElementById(id);

function render(report) {
  if (!report) {
    $('status').className = 'status unknown';
    $('headline').textContent = 'Not a watched site';
    $('subline').textContent = 'Sites on *.eth.limo are checked automatically. Add other dApps in settings.';
    return;
  }
  const [headline, sub] = HEADLINES[report.status] || HEADLINES.unverifiable;
  $('status').className = `status ${report.status}`;
  $('headline').textContent = headline;
  $('subline').textContent = report.error || sub;
  $('meta').hidden = false;
  $('ens').textContent = report.ensName;
  $('cid').textContent = report.cid || '—';

  const order = { mismatch: 0, 'not-in-build': 0, external: 1, unverifiable: 2, unsupported: 2, match: 3 };
  const rows = [...report.resources].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));
  $('resources').replaceChildren(
    ...rows.map((r) => {
      const li = document.createElement('li');
      li.className = r.status;
      const label = document.createElement('span');
      label.className = 'label';
      label.textContent = LABELS[r.status] || r.status;
      const path = document.createElement('code');
      path.textContent = r.external ? r.url : r.path;
      li.append(label, path);
      const note = r.detail || (r.refetched && r.status === 'match' ? 're-downloaded, not read from cache' : '');
      if (note) {
        const d = document.createElement('div');
        d.className = 'detail';
        d.textContent = note;
        li.append(d);
      }
      return li;
    }),
  );
}

$('options').addEventListener('click', (e) => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
render(tab ? await chrome.runtime.sendMessage({ type: 'getReport', tabId: tab.id }) : null);
