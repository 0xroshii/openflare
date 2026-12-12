import { mergeConfig } from './config.js';
import { normalizeName } from './ens.js';

const $ = (id) => document.getElementById(id);
const lines = (text) => text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

function httpsOrigin(value) {
  const u = new URL(value);
  if (u.protocol !== 'https:') throw new Error(`${value} must use https`);
  return u;
}

/** Parse and validate the form. Throws with a readable message. */
function readForm() {
  const sites = {};
  for (const line of lines($('sites').value)) {
    const [host, name] = line.split('=').map((s) => s && s.trim());
    if (!host || !name) throw new Error(`"${line}" should look like "app.example.org = example.eth"`);
    if (!/^[a-z0-9.-]+$/i.test(host)) throw new Error(`"${host}" is not a hostname`);
    sites[host.toLowerCase()] = normalizeName(name);
  }
  const rpcs = lines($('rpcs').value).map((u) => httpsOrigin(u).href.replace(/\/$/, ''));
  const gateways = lines($('gateways').value).map((u) => httpsOrigin(u).origin);
  const quorum = Number($('quorum').value);
  if (!Number.isInteger(quorum) || quorum < 1) throw new Error('Quorum must be a whole number of at least 1');
  if (quorum > rpcs.length) throw new Error(`Quorum ${quorum} is more than the ${rpcs.length} RPC endpoints listed`);
  if (!gateways.length) throw new Error('List at least one gateway');
  return { sites, rpcs, quorum, gateways };
}

function show(text, isError = false) {
  $('message').textContent = text;
  $('message').className = isError ? 'error' : '';
}

const { config: stored } = await chrome.storage.local.get('config');
const config = mergeConfig(stored);
$('sites').value = Object.entries(config.sites).map(([h, n]) => `${h} = ${n}`).join('\n');
$('rpcs').value = config.rpcs.join('\n');
$('quorum').value = config.quorum;
$('gateways').value = config.gateways.join('\n');

$('save').addEventListener('click', () => {
  let next;
  try {
    next = readForm();
  } catch (e) {
    show(e.message, true);
    return;
  }
  // Permission prompts must start inside the click, before any other await.
  const origins = [
    ...Object.keys(next.sites).map((h) => `https://${h}/*`),
    ...next.rpcs.map((u) => `${new URL(u).origin}/*`),
    ...next.gateways.map((g) => `${g}/*`),
  ];
  chrome.permissions.request({ origins }).then(async (granted) => {
    if (!granted) {
      show('Not saved: the extension needs access to those sites to check them.', true);
      return;
    }
    await chrome.storage.local.set({ config: { ...config, ...next } });
    show('Saved. Reload open tabs of newly added sites.');
  }, (e) => show(e.message, true));
});
