// Identity first-party and AA permit audiences, shared with the Python SDK.
// New first-party clients must explicitly set pqPin even before this snapshot is refreshed.
export const firstPartyAudiences = new Set([
  'citrate-explorer',
  'citrate-dashboard',
  'citrate-studio',
  'memrizz',
  'citrate-atlas',
  'citrate-dataroom',
  'citrate-buyer-webapp',
  'citrate-comms-web',
  'american-learning-federation',
  'alf-portal-web',
  'citrate-core',
  'citrate-account',
  'core-membership',
  'citrate-radar',
  'citrate-wallet-extension',
  'citrate-gui-native',
]);
