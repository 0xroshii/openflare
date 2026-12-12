# OpenFlare Frontend Verifier

A browser extension (Chrome, Brave, Edge) and command-line checker that answer one question:

> **Is the code this dApp just served me the same code its team published on-chain?**

Most large dApp frontend losses came through the web2 layer, not the contracts:

- **BadgerDAO (2021):** a stolen Cloudflare API key was used to inject a wallet drainer through
  Cloudflare Workers (~$120M).
- **Curve (2022) and the Squarespace hijacks (2024):** domains were taken over and pointed at drainer sites.

In every case the served JavaScript differed from what the team had built. This tool notices that.

## How it works

1. **The team publishes a build.** Its static frontend goes to IPFS, and the ENS name's
   `contenthash` points to that build's CID. Ideally the ENS name is held by a multisig behind a
   timelock, so a stolen key cannot swap the build instantly.
2. **The extension finds the ENS name.** It does this from the hostname (`name.eth.limo`,
   `name.eth.link`) or from a mapping the user adds (`app.example.org = example.eth`). It never
   takes the name from the page, because a compromised page would just name whatever it likes.
3. **It resolves the name on-chain.** It sends `eth_call` to the ENS registry and resolver
   through several independent RPC operators. At least `quorum` of them must answer and all
   answers must agree, or the result is *unverifiable*. One lying RPC can't produce a false
   "verified".
4. **It fetches the published files trustlessly.** It requests CAR files from IPFS gateways
   (`?format=car`) and re-hashes every block against its CID before use. A gateway can refuse
   to answer, but it can't lie.
5. **It hashes what the page actually loaded.** This covers the HTML document (including inline
   scripts), scripts, module preloads, stylesheets, WASM, same-origin JSON, the page's service
   worker script, and chunks loaded later. Bytes are read from the browser's HTTP cache, so the
   tool checks the exact copy the browser executed.
6. **It compares the two and reports:**

| Badge | Status | Meaning |
|---|---|---|
| ✓ green | verified | Every checked file is byte-identical to the on-chain build |
| ! amber | warning | Build files match, but code is also loaded from other origins |
| ? grey | unverifiable | The check couldn't finish (RPCs disagree, gateways down, ...). Not proof of tampering |
| ✗ red | mismatch | A file was modified, or code was served that isn't in the build |

On a mismatch it shows a red banner in the page and a **system notification**. The page can
remove the banner, but it can't hide the notification or the badge.

There's no build step and there are no dependencies. Keccak-256, CID/multibase, CAR, dag-pb and
UnixFS decoding are implemented in `src/` in about 800 lines, so the whole trust base can be
reviewed in one sitting.

## Install (developer mode)

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select this folder (`extensions/frontend-verifier`).
3. Visit any `*.eth.limo` site, for example `https://vitalik.eth.limo/`, and click the toolbar icon.
4. To watch a dApp on an ordinary domain, open the extension's **Settings** and add
   `app.example.org = example.eth`. Take the ENS name from the project's docs or contracts.

## Command-line / watcher bot

The same verification logic runs under Node 20+ with no install step:

```bash
node scripts/check-site.mjs https://vitalik.eth.limo/
node scripts/check-site.mjs https://app.example.org/ example.eth --json
```

The exit code is `0` for verified or warning, `1` for mismatch and `2` for unverifiable. Run it
on a schedule to get alerted the moment a served frontend stops matching its on-chain build.
Unlike the extension, the CLI only sees files the HTML references directly.

## Tests

```bash
npm test          # unit tests: synthetic IPFS DAGs, tampering, lying RPCs, gateway failover
```

Live check, verified on 2026-12-12: `node scripts/check-site.mjs https://vitalik.eth.limo/`
matched `bafybeihjwbshmaedjd2uqbcslpmpxfuebqzmbn2zye77d4k3qa6cf7v2km`. A modified stylesheet
and an injected script were both flagged against the same live data.

## What it does not protect against (read this)

- **Only sites whose team publishes to ENS + IPFS.** Without an on-chain build there's nothing to
  compare against.
- **The ENS name's controller is trusted.** If the keys that set `contenthash` are stolen, the
  attacker's build *is* the published build. Put the name behind a multisig and a timelock, and
  watch for pending changes.
- **RPC quorum isn't a light client.** Several colluding RPC operators could agree on a false
  answer. The upgrade path is to embed [Helios](https://github.com/a16z/helios) and check state
  proofs against Ethereum consensus.
- **It warns; it can't block signing.** Browsers don't let one extension stop another (the
  wallet) from signing. Real enforcement needs wallets to run this check before they show a
  signing prompt. That's the integration worth pursuing next.
- **The extension needs the cached copy.** If a response is marked `no-store`, the extension has
  to download it again, and a hostile server can then tell that request apart from the original
  page load. The popup marks those files "re-downloaded, not read from cache".
- **Not covered yet:** IPNS contenthashes (mutable by design, so refused), Swarm/Arweave,
  wildcard and off-chain (CCIP-read) ENS names, non-ASCII names, HAMT-sharded directories (folders
  with thousands of files), and Firefox.
- **Same-origin dynamic endpoints.** A same-origin `.json` that isn't part of the build (an API
  response, for example) is reported as "not in build". This tool targets static frontends.

## Layout

```
manifest.json        MV3 manifest (permissions: storage, scripting, notifications)
src/background.js    service worker: content-script registration, badge, notifications
src/content.js       collects and hashes the code the page loaded
src/verify.js        compares served hashes with the build (pure, Node-testable)
src/ens.js           ENS resolution with RPC quorum
src/ipfs.js          trustless gateway client and CAR verification
src/unixfs.js        dag-pb / UnixFS decoding and path walking
src/cid.js           CIDs, multihash, base32/base58
src/keccak.js        Keccak-256 for ENS namehash
scripts/             check-site.mjs (CLI), make-icons.mjs
test/                node:test suites and synthetic-DAG helpers
```
