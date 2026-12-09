import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex, utf8 } from '@scure/base';
import { getNetwork } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';

export type PrivacyProfileLevel = 'standard' | 'enhanced' | 'anonymous' | 'confidential' | 'maximum';

export type TransportPolicyMode = 'offline-only' | 'tor-only' | 'i2p-only' | 'tor-or-i2p' | 'user-rpc-opt-in';

export interface PrivacyEvaluationInput {
  profile: PrivacyProfileLevel;
  assetId: AssetId;
  networkId: string;
  addressType?: string;
  hostedOnTorOrI2p?: boolean;
  qualifiedFheRuntime?: boolean;
}

export interface PrivacyEvaluationResult {
  allowed: boolean;
  profile: PrivacyProfileLevel;
  reason: string;
  disclosures: string[];
}

export interface EndpointValidationResult {
  allowed: boolean;
  transport: 'onion-v3' | 'i2p' | 'localhost' | 'clearnet' | 'invalid';
  reason: string;
  warnings: string[];
}

export interface GhostPayAdapterV1 {
  schema: 'ghostpay.adapter.v1';
  connected: false;
  isolationPolicy: string;
  describeIntegrationBoundary(): string[];
}

export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

const ONION_V3_REGEX = /^[a-z2-7]{56}\.onion$/;
const I2P_HOST_REGEX = /^(?:[a-z2-7]{52}\.b32\.i2p|[a-z0-9-]+\.i2p)$/;

export function evaluatePrivacyProfile(input: PrivacyEvaluationInput): PrivacyEvaluationResult {
  const net = getNetwork(input.networkId);
  const disclosures: string[] = [
    'Hosting a web page on Tor or I2P protects website transport metadata, NOT an inherently public blockchain ledger.',
    'External browser wallet extensions and standalone wallets may connect to clearnet RPC nodes outside your Tor/I2P proxy.',
  ];

  if (!net) {
    return { allowed: false, profile: input.profile, reason: `Unknown network ${input.networkId}.`, disclosures };
  }

  const isMonero = input.assetId === 'XMR' && net.family === 'xmr';

  switch (input.profile) {
    case 'standard':
      return {
        allowed: true,
        profile: 'standard',
        reason: 'Standard static zero-tracker mode permitted for all verified crypto assets.',
        disclosures,
      };
    case 'enhanced':
      if (!isMonero) {
        disclosures.push(
          `${input.assetId} on ${net.name} is a public transparent ledger; rotate receiving addresses per campaign and avoid address reuse.`
        );
      }
      return {
        allowed: true,
        profile: 'enhanced',
        reason: isMonero
          ? 'Enhanced privacy satisfied by Monero RingCT/stealth addresses with unique subaddress recommendation.'
          : 'Enhanced transport/UI hygiene permitted with explicit public-ledger transparency warning.',
        disclosures,
      };
    case 'anonymous':
      if (!isMonero) {
        return {
          allowed: false,
          profile: 'anonymous',
          reason: `Fail-closed: ${input.assetId} on ${net.name} is a public ledger and cannot satisfy Anonymous profile even when accessed over Tor or I2P.`,
          disclosures,
        };
      }
      if (!input.hostedOnTorOrI2p) {
        return {
          allowed: false,
          profile: 'anonymous',
          reason: 'Fail-closed: Anonymous profile requires Tor (.onion) or I2P (.i2p) transport in addition to Monero.',
          disclosures,
        };
      }
      if (input.addressType && input.addressType !== 'subaddress') {
        disclosures.push('Recommend switching from Monero primary address to a unique subaddress (8...) per storefront.');
      }
      disclosures.push('Residual risks remain: timing correlation, remote-node IP leaks if wallet is unproxied, and statistical ring-signature heuristics.');
      return {
        allowed: true,
        profile: 'anonymous',
        reason: 'Monero over Tor/I2P satisfies Anonymous profile boundaries with documented residual disclosures.',
        disclosures,
      };
    case 'confidential':
    case 'maximum':
      if (!input.qualifiedFheRuntime) {
        return {
          allowed: false,
          profile: input.profile,
          reason: `Fail-closed: ${input.profile} profile requires an independently audited FHE/ZK confidential settlement runtime not available in pure static browser mode.`,
          disclosures,
        };
      }
      return {
        allowed: true,
        profile: input.profile,
        reason: `Qualified confidential runtime attached for ${input.profile} profile.`,
        disclosures,
      };
  }
}

export function validateTransportEndpoint(
  endpointUrl: string,
  policy: TransportPolicyMode
): EndpointValidationResult {
  const warnings: string[] = [];
  if (policy === 'offline-only') {
    return {
      allowed: false,
      transport: 'invalid',
      reason: 'Offline-only policy blocks all outbound network endpoints.',
      warnings,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    return { allowed: false, transport: 'invalid', reason: 'Malformed endpoint URL.', warnings };
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'http:' && proto !== 'https:') {
    return { allowed: false, transport: 'invalid', reason: `Unsupported endpoint scheme ${proto}.`, warnings };
  }

  const host = parsed.hostname.toLowerCase();
  if (host.endsWith('.onion')) {
    if (!ONION_V3_REGEX.test(host)) {
      return {
        allowed: false,
        transport: 'invalid',
        reason: 'Only Tor v3 onion hostnames (56 base32 chars + .onion) are permitted; deprecated v2 .onion rejected.',
        warnings,
      };
    }
    const ok = policy === 'tor-only' || policy === 'tor-or-i2p' || policy === 'user-rpc-opt-in';
    return {
      allowed: ok,
      transport: 'onion-v3',
      reason: ok ? 'Valid Tor v3 onion endpoint.' : `Policy "${policy}" does not allow .onion endpoints.`,
      warnings: ['Ensure DNS resolution occurs strictly inside the Tor SOCKS5h proxy to prevent clearnet DNS leaks.'],
    };
  }

  if (host.endsWith('.i2p')) {
    if (!I2P_HOST_REGEX.test(host)) {
      return { allowed: false, transport: 'invalid', reason: 'Malformed I2P hostname or .b32.i2p address.', warnings };
    }
    const ok = policy === 'i2p-only' || policy === 'tor-or-i2p' || policy === 'user-rpc-opt-in';
    return {
      allowed: ok,
      transport: 'i2p',
      reason: ok ? 'Valid I2P eepsite/RPC endpoint.' : `Policy "${policy}" does not allow .i2p endpoints.`,
      warnings: ['Route requests through local I2P HTTP proxy (127.0.0.1:4444) and disable WebRTC/clearnet fallbacks.'],
    };
  }

  if (host === '127.0.0.1' || host === 'localhost' || host === '[::1]') {
    return {
      allowed: true,
      transport: 'localhost',
      reason: 'Localhost self-hosted node/proxy endpoint permitted.',
      warnings,
    };
  }

  // Clearnet endpoint
  if (policy === 'tor-only' || policy === 'i2p-only' || policy === 'tor-or-i2p') {
    return {
      allowed: false,
      transport: 'clearnet',
      reason: `Clearnet endpoint "${host}" blocked under "${policy}" anonymity policy to prevent IP/DNS metadata leaks.`,
      warnings,
    };
  }

  if (proto !== 'https:') {
    return {
      allowed: false,
      transport: 'clearnet',
      reason: 'Clearnet user-opted RPC endpoints must use HTTPS.',
      warnings,
    };
  }

  return {
    allowed: true,
    transport: 'clearnet',
    reason: 'User opt-in clearnet HTTPS endpoint allowed with privacy warning.',
    warnings: [
      `Clearnet RPC "${host}" can observe your IP address, queried addresses, and transaction timing unless proxied over Tor.`,
    ],
  };
}

export function createGhostPayAdapterV1(): GhostPayAdapterV1 {
  return Object.freeze({
    schema: 'ghostpay.adapter.v1',
    connected: false,
    isolationPolicy: 'Strictly decoupled versioned adapter boundary; never imports, mutates, or activates GhostPay beta code.',
    describeIntegrationBoundary: () => [
      'Versioned schema ghostpay.adapter.v1 communicates only through explicit user-approved serialized payment intents.',
      'GhostPay integration remains disabled until independently qualified and enabled by the user.',
    ],
  });
}

export function createSignedNostrProfileEvent(input: {
  name: string;
  about: string;
  ghostipUrl: string;
  privateKeyHex?: string;
  createdAtSec?: number;
}): { event: NostrEvent; publicKeyHex: string; privateKeyHex: string } {
  const privBytes = input.privateKeyHex ? hex.decode(input.privateKeyHex) : schnorr.keygen().secretKey;
  const pubHex = hex.encode(schnorr.getPublicKey(privBytes));
  const created_at = input.createdAtSec ?? Math.floor(Date.now() / 1000);
  const content = JSON.stringify({
    name: input.name.trim().slice(0, 80),
    about: input.about.trim().slice(0, 280),
    website: input.ghostipUrl.trim().slice(0, 200),
    ghostip_schema: 'ghostip.profile.v1',
  });
  const tags: string[][] = [['client', 'GhosTip'], ['r', input.ghostipUrl.trim().slice(0, 200)]];
  const serialized = JSON.stringify([0, pubHex, created_at, 0, tags, content]);
  const idBytes = sha256(utf8.decode(serialized));
  const id = hex.encode(idBytes);
  const sig = hex.encode(schnorr.sign(idBytes, privBytes));

  return {
    event: { id, pubkey: pubHex, created_at, kind: 0, tags, content, sig },
    publicKeyHex: pubHex,
    privateKeyHex: hex.encode(privBytes),
  };
}

export function verifyNostrEvent(event: NostrEvent): boolean {
  try {
    const serialized = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
    const idBytes = sha256(utf8.decode(serialized));
    if (hex.encode(idBytes) !== event.id) return false;
    return schnorr.verify(hex.decode(event.sig), idBytes, hex.decode(event.pubkey));
  } catch {
    return false;
  }
}

export interface PirDiscoveryRequest {
  schema: 'ghostip.pir-interface.v1';
  status: 'opt-in-external-service-required';
  notice: string;
}

export function describePirDiscoveryInterface(): PirDiscoveryRequest {
  return {
    schema: 'ghostip.pir-interface.v1',
    status: 'opt-in-external-service-required',
    notice: 'Private Information Retrieval (PIR) / oblivious transaction scanning requires an independent PIR server or self-hosted light-wallet index; not available in zero-backend static mode.',
  };
}
