import { sha256 } from '@noble/hashes/sha2.js';
import { base58xrp, hex } from '@scure/base';
import {
  checkMemoField,
  decodeXrpCanonicalAccount,
  validateAddressForPair,
  validateXrpAddress,
  validateXrpDestinationTag,
} from '../../registry/index.ts';
import {
  WALLET_HANDOFF_NETWORK_NOTE,
  buildPaymentRequest,
  cleanUriText,
  requireValidPairAndTarget,
  type ChainAdapter,
  type CreateRequestParams,
  type PaymentRequest,
  type WalletCapabilities,
} from '../shared.ts';

/** XRPL mainnet base account reserve (1 XRP = 1,000,000 drops). */
const XRP_ACCOUNT_RESERVE_DROPS = 1_000_000n;
const MAX_XRP_DROPS = 10n ** 17n;
const UTF8_TEXT_PLAIN_HEX = '746578742F706C61696E'; // hex("text/plain")

export interface ConvertedXrpAddress {
  networkId: 'xrpl:mainnet' | 'xrpl:testnet';
  testnet: boolean;
  inputType: 'classic' | 'x-address';
  classicAddress: string;
  xAddress: string;
  accountIdHex: string;
  destinationTag?: number;
}

export interface XrplMemoEntry {
  Memo: {
    MemoType: string;
    MemoData: string;
  };
}

export interface XrplPaymentTemplate {
  TransactionType: 'Payment';
  Destination: string;
  Amount: string;
  DestinationTag?: number;
  Memos?: XrplMemoEntry[];
  Flags: 0;
}

function encodeXrpCheck(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(checksum, payload.length);
  return base58xrp.encode(full);
}

/**
 * Converts between XRPL Classic `r...` (+ optional DestinationTag) and XLS-5d X-Address (`X...` mainnet / `T...` testnet).
 * Validates the address, network, checksum, uint32 tag bounds, and refuses XRPL zero/blackhole/genesis accounts.
 */
export function convertXrpAddress(
  address: string,
  networkId: string,
  destinationTag?: number | string
): ConvertedXrpAddress {
  if (networkId !== 'xrpl:mainnet' && networkId !== 'xrpl:testnet') {
    throw new Error(`Unsupported XRPL network "${networkId}". Expected "xrpl:mainnet" or "xrpl:testnet".`);
  }
  const testnet = networkId === 'xrpl:testnet';
  let explicitTagStr: string | undefined;
  if (destinationTag !== undefined && destinationTag !== null) {
    if (typeof destinationTag === 'number') {
      if (!Number.isSafeInteger(destinationTag) || destinationTag < 0 || destinationTag > 0xffffffff) {
        throw new Error('XRP destination tag must be an unsigned 32-bit integer (0 to 4294967295).');
      }
      explicitTagStr = String(destinationTag);
    } else if (typeof destinationTag === 'string') {
      const check = validateXrpDestinationTag(destinationTag);
      if (!check.valid) throw new Error(check.error ?? 'Invalid XRP destination tag.');
      explicitTagStr = check.tag !== undefined ? String(check.tag) : undefined;
    } else {
      throw new Error('XRP destination tag must be a uint32 number or digit string.');
    }
  }

  const val = validateXrpAddress({ address, destinationTag: explicitTagStr }, testnet);
  if (!val.valid) {
    throw new Error(val.error ?? 'Invalid XRP address.');
  }
  const decoded = decodeXrpCanonicalAccount(address, testnet);
  if (!decoded.valid || !decoded.accountIdHex || !decoded.addressType) {
    throw new Error(decoded.error ?? 'Failed to decode canonical XRP account.');
  }

  const accountId = hex.decode(decoded.accountIdHex);
  const classicPayload = new Uint8Array(21);
  classicPayload[0] = 0x00;
  classicPayload.set(accountId, 1);
  const classicAddress = encodeXrpCheck(classicPayload);

  const effectiveTag = val.embeddedDestinationTag;
  const xPayload = new Uint8Array(31);
  xPayload[0] = testnet ? 0x04 : 0x05;
  xPayload[1] = testnet ? 0x93 : 0x44;
  xPayload.set(accountId, 2);
  if (effectiveTag !== undefined) {
    xPayload[22] = 0x01;
    xPayload[23] = effectiveTag & 0xff;
    xPayload[24] = (effectiveTag >>> 8) & 0xff;
    xPayload[25] = (effectiveTag >>> 16) & 0xff;
    xPayload[26] = (effectiveTag >>> 24) & 0xff;
  }
  const xAddress = encodeXrpCheck(xPayload);

  return {
    networkId,
    testnet,
    inputType: decoded.addressType,
    classicAddress,
    xAddress,
    accountIdHex: decoded.accountIdHex,
    ...(effectiveTag !== undefined ? { destinationTag: effectiveTag } : {}),
  };
}

/**
 * Builds a canonical unsigned XRPL `Payment` JSON transaction template from a validated XRP PaymentRequest.
 * Normalizes X-Address destinations to Classic `r...` + `DestinationTag`, encodes `Memos` as uppercase UTF-8 hex,
 * and sets `Flags: 0` (tfPartialPayment is explicitly disabled).
 */
export function buildXrplPaymentTemplate(req: PaymentRequest): XrplPaymentTemplate {
  if (!req || req.assetId !== 'XRP') {
    throw new Error('XRPL payment template requires an XRP PaymentRequest.');
  }
  if (req.networkId !== 'xrpl:mainnet' && req.networkId !== 'xrpl:testnet') {
    throw new Error(`Unsupported XRPL network "${String(req.networkId)}".`);
  }
  if (typeof req.amountAtomic !== 'string' || !/^[1-9]\d*$/.test(req.amountAtomic)) {
    throw new Error('XRPL PaymentRequest amountAtomic must be a positive integer drops string.');
  }
  if (BigInt(req.amountAtomic) > MAX_XRP_DROPS) {
    throw new Error('XRPL payment drops amount exceeds protocol maximum (1e17 drops).');
  }
  const converted = convertXrpAddress(req.recipient, req.networkId, req.destinationTag);
  let memos: XrplMemoEntry[] | undefined;
  if (req.memo !== undefined && req.memo !== null) {
    const memoErr = checkMemoField(req.memo);
    if (memoErr) throw new Error(memoErr);
    const cleaned = cleanUriText(req.memo, 120, 'memo');
    if (cleaned) {
      const memoHex = hex.encode(new TextEncoder().encode(cleaned)).toUpperCase();
      memos = [
        {
          Memo: {
            MemoType: UTF8_TEXT_PLAIN_HEX,
            MemoData: memoHex,
          },
        },
      ];
    }
  }
  return {
    TransactionType: 'Payment',
    Destination: converted.classicAddress,
    Amount: req.amountAtomic,
    ...(converted.destinationTag !== undefined ? { DestinationTag: converted.destinationTag } : {}),
    ...(memos ? { Memos: memos } : {}),
    Flags: 0,
  };
}

export const xrplAdapter: ChainAdapter = {
  family: 'xrpl',

  validateDestination: validateAddressForPair,

  createPaymentRequest(params: CreateRequestParams): PaymentRequest {
    const { net, validation, recipient, amountDecimal } = requireValidPairAndTarget(params);
    const destinationTag = validation.embeddedDestinationTag;
    const memo = cleanUriText(params.target.memo, 120, 'memo') || undefined;

    const warnings = [
      ...validation.warnings,
      'XRPL accounts require a base reserve (currently 1 XRP on mainnet, historically 10 XRP) to activate a new account; smaller first transfers to an unfunded address will fail.',
      'No single universal payment URI scheme works across all XRPL wallets; explicitly verify address, exact destination tag (if required), and amount in your wallet.',
    ];
    if (params.amountAtomic < XRP_ACCOUNT_RESERVE_DROPS) {
      warnings.push(
        `Amount ${amountDecimal} XRP (${params.amountAtomic.toString()} drops) is below the 1 XRP (1,000,000 drops) reserve for unfunded accounts.`
      );
    }
    if (destinationTag !== undefined) {
      warnings.push(`Destination Tag ${destinationTag} is REQUIRED for this recipient; omitting it can result in permanently misrouted funds.`);
    }

    // Explicit copy-verify rather than a non-standard invented URI scheme
    return buildPaymentRequest(
      params,
      { net, recipient, amountDecimal },
      { destinationTag, ...(memo ? { memo } : {}), copyFallbackRequired: true },
      { kind: 'copy-verify', recipient, amountDecimal, destinationTag, ...(memo ? { memo } : {}) },
      warnings,
      this.describePrivacyLimits('XRP')
    );
  },

  connectExternalWallet(): WalletCapabilities {
    return {
      available: true,
      providerName: 'External XRPL Wallet (Copy-and-Verify / Xaman)',
      supportsDirectSend: false,
      supportsUriDeepLink: false,
      bridgeMode: 'none',
      handoffMode: 'copy-verify',
      notes: [
        'Copy the validated Classic r-address (with exact Destination Tag) or X-Address directly into your XRPL wallet.',
        'XRPL ledger finality is achieved once a transaction is included in a validated ledger.',
      ],
    };
  },

  describePrivacyLimits(): string[] {
    return [
      'XRP Ledger transactions, amounts, accounts, and destination tags are permanently public.',
      'Destination tags can further correlate payments to specific creator accounts or custodial deposit sub-accounts.',
      WALLET_HANDOFF_NETWORK_NOTE,
    ];
  },
};
