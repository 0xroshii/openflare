// Default settings and the host -> ENS name mapping.

export const DEFAULT_CONFIG = {
  // Explicit mappings for dApps served on ordinary domains: { "app.example.org": "example.eth" }.
  // The mapping must come from the user (or a curated list), never from the page itself:
  // a compromised page would simply claim whatever name it likes.
  sites: {},
  // Independent operators. Every answering endpoint must agree, and at least `quorum` must answer.
  rpcs: [
    'https://ethereum-rpc.publicnode.com',
    'https://gateway.tenderly.co/public/mainnet',
    'https://eth-pokt.nodies.app',
    'https://eth.rpc.blxrbdn.com',
  ],
  quorum: 2,
  // Trustless (CAR) gateways. Their answers are hash-verified, so they only need to be available.
  gateways: ['https://trustless-gateway.link', 'https://ipfs.filebase.io', 'https://gateway.pinata.cloud'],
  ensCacheSeconds: 60,
};

// ENS gateways whose hostnames encode the name: vitalik.eth.limo -> vitalik.eth
const ENS_GATEWAY_SUFFIXES = ['.eth.limo', '.eth.link'];

/** Returns the ENS name a host must match, or null if the host is not watched. */
export function ensNameForHost(host, config) {
  const h = host.toLowerCase();
  if (config.sites && Object.hasOwn(config.sites, h)) return config.sites[h];
  for (const suffix of ENS_GATEWAY_SUFFIXES) {
    if (h.endsWith(suffix) && h.length > suffix.length) return h.slice(0, -suffix.length) + '.eth';
  }
  return null;
}

export function contentScriptMatches(config) {
  return [
    ...ENS_GATEWAY_SUFFIXES.map((s) => `https://*${s}/*`),
    ...Object.keys(config.sites || {}).map((h) => `https://${h}/*`),
  ];
}

export function mergeConfig(stored) {
  return { ...DEFAULT_CONFIG, ...(stored || {}) };
}
