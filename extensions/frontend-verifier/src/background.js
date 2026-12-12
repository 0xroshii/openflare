// Extension service worker: registers the content script on watched hosts, runs the
// verification, and reports through the badge and a system notification (which the
// page cannot hide, unlike the in-page banner).

import { Verifier, mergeReports } from './verify.js';
import { contentScriptMatches, ensNameForHost, mergeConfig } from './config.js';

const verifier = new Verifier();
const SCRIPT_ID = 'openflare-frontend-verifier';

const BADGE = {
  checking: ['…', '#6b7280'],
  verified: ['✓', '#15803d'],
  warning: ['!', '#b45309'],
  unverifiable: ['?', '#6b7280'],
  mismatch: ['✗', '#b91c1c'],
};

async function getConfig() {
  const { config } = await chrome.storage.local.get('config');
  return mergeConfig(config);
}

async function syncContentScripts() {
  const config = await getConfig();
  const matches = [];
  for (const m of contentScriptMatches(config)) {
    if (await chrome.permissions.contains({ origins: [m] })) matches.push(m);
  }
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] });
  if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  if (matches.length) {
    await chrome.scripting.registerContentScripts([
      { id: SCRIPT_ID, js: ['src/content.js'], matches, runAt: 'document_idle', persistAcrossSessions: true },
    ]);
  }
}

chrome.runtime.onInstalled.addListener(syncContentScripts);
chrome.runtime.onStartup.addListener(syncContentScripts);
chrome.permissions.onAdded.addListener(syncContentScripts);
chrome.permissions.onRemoved.addListener(syncContentScripts);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.config) syncContentScripts();
});

async function setBadge(tabId, status) {
  const [text, color] = BADGE[status] || BADGE.unverifiable;
  await chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  await chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

const reportKey = (tabId) => `report:${tabId}`;

chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading') {
    chrome.storage.session.remove(reportKey(tabId));
    chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
  }
});
chrome.tabs.onRemoved.addListener((tabId) => {
  tabLocks.delete(tabId);
  chrome.storage.session.remove(reportKey(tabId));
});

function notifyMismatch(report, host) {
  const bad = report.resources.filter((r) => r.status === 'mismatch' || r.status === 'not-in-build');
  chrome.notifications.create(`mismatch:${host}:${Date.now()}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title: `${host} does not match ${report.ensName}`,
    message:
      `${bad.length} file(s) differ from the build published on-chain. ` +
      'Do not connect your wallet or sign anything on this page.',
    priority: 2,
    requireInteraction: true,
  });
}

async function handleVerify(msg, sender) {
  // Only trust what the browser tells us about the sender, never the page's own claims.
  if (!sender.tab || sender.frameId !== 0 || !sender.url) return { status: 'ignored' };
  const tabId = sender.tab.id;
  const url = new URL(sender.url);
  if (url.protocol !== 'https:') return { status: 'ignored' };

  const config = await getConfig();
  const ensName = ensNameForHost(url.hostname, config);
  if (!ensName) return { status: 'unwatched' };

  const key = reportKey(tabId);
  if (!(await chrome.storage.session.get(key))[key]) await setBadge(tabId, 'checking');

  const report = await verifier.verifyPage(
    {
      pageUrl: url.origin + url.pathname,
      pageKey: sender.documentId || url.origin + url.pathname,
      ensName,
      resources: Array.isArray(msg.resources) ? msg.resources.slice(0, 500) : [],
    },
    config,
  );
  // Batches for one tab can finish out of order; serialise the read-merge-write.
  return withTabLock(tabId, async () => {
    const prev = (await chrome.storage.session.get(key))[key];
    const merged = mergeReports(prev, report);
    await chrome.storage.session.set({ [key]: merged });
    await setBadge(tabId, merged.status);
    if (merged.status === 'mismatch' && prev?.status !== 'mismatch') notifyMismatch(merged, url.hostname);
    return merged;
  });
}

const tabLocks = new Map();
function withTabLock(tabId, fn) {
  const run = (tabLocks.get(tabId) || Promise.resolve()).then(fn);
  tabLocks.set(tabId, run.catch(() => {}));
  return run;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  let work;
  if (msg?.type === 'verify') work = handleVerify(msg, sender);
  else if (msg?.type === 'getReport' && !sender.tab) {
    work = chrome.storage.session.get(reportKey(msg.tabId)).then((r) => r[reportKey(msg.tabId)] || null);
  } else return false;
  work.then(sendResponse, (e) => sendResponse({ status: 'unverifiable', error: e.message }));
  return true;
});
