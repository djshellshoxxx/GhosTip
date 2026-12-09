import { base64 } from '@scure/base';
import { getAsset } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { formatAtomicToDecimal } from '../core/index.ts';
import type { DonationReceipt } from '../receipts/index.ts';

export const SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'ja'] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];

export interface I18nStrings {
  tagline: string;
  generateWidget: string;
  copyCode: string;
  downloadStandalone: string;
  maintainerNote: string;
  nonCustodialNotice: string;
  verifyWalletWarning: string;
  supportCreator: string;
  addressValid: string;
  addressInvalid: string;
}

const DICTIONARY: Readonly<Record<Locale, I18nStrings>> = Object.freeze({
  en: {
    tagline: 'Support creators. Not gatekeepers.',
    generateWidget: 'Generate Widget',
    copyCode: 'Copy Code',
    downloadStandalone: 'Download Standalone HTML',
    maintainerNote: 'Optional GhosTip maintainer contribution: exactly 0.0055 units of the selected asset (additional to creator donation, requires explicit consent and verified owner address).',
    nonCustodialNotice: 'Crypto-only, non-custodial, zero trackers, zero fiat rails. Your wallet signs every transfer.',
    verifyWalletWarning: 'Always verify the network, contract/tag, and every character of the address in your wallet before signing.',
    supportCreator: 'Support this creator',
    addressValid: 'Address validated for exact network.',
    addressInvalid: 'Address failed network or checksum validation.',
  },
  es: {
    tagline: 'Apoya a creadores. Sin intermediarios.',
    generateWidget: 'Generar Widget',
    copyCode: 'Copiar Código',
    downloadStandalone: 'Descargar HTML Independiente',
    maintainerNote: 'Contribución opcional al mantenedor de GhosTip: exactamente 0.0055 unidades del activo seleccionado (adicional a la donación al creador; requiere consentimiento explícito).',
    nonCustodialNotice: 'Solo criptomonedas, sin custodia, sin rastreadores y sin pagos fiat. Tu cartera firma cada transferencia.',
    verifyWalletWarning: 'Verifica siempre la red, el contrato/etiqueta y cada carácter de la dirección en tu cartera antes de firmar.',
    supportCreator: 'Apoyar a este creador',
    addressValid: 'Dirección validada para la red seleccionada.',
    addressInvalid: 'La dirección no superó la validación de red o suma de verificación.',
  },
  fr: {
    tagline: 'Soutenez les créateurs. Pas les intermédiaires.',
    generateWidget: 'Générer le Widget',
    copyCode: 'Copier le Code',
    downloadStandalone: 'Télécharger HTML Autonome',
    maintainerNote: 'Contribution facultative au mainteneur GhosTip : exactement 0.0055 unité de l’actif sélectionné (en plus du don au créateur, avec consentement explicite).',
    nonCustodialNotice: 'Crypto uniquement, non-custodial, sans traceurs ni monnaie fiat. Votre portefeuille signe chaque transfert.',
    verifyWalletWarning: 'Vérifiez toujours le réseau, le contrat/tag et chaque caractère de l’adresse dans votre portefeuille avant de signer.',
    supportCreator: 'Soutenir ce créateur',
    addressValid: 'Adresse validée pour le réseau exact.',
    addressInvalid: 'Échec de validation réseau ou de somme de contrôle.',
  },
  de: {
    tagline: 'Unterstütze Kreative. Keine Gatekeeper.',
    generateWidget: 'Widget erstellen',
    copyCode: 'Code kopieren',
    downloadStandalone: 'Eigenständiges HTML herunterladen',
    maintainerNote: 'Optionale GhosTip-Maintainer-Unterstützung: exakt 0.0055 Einheiten des gewählten Assets (zusätzlich zur Spende, nur mit ausdrücklicher Zustimmung).',
    nonCustodialNotice: 'Nur Krypto, Non-Custodial, ohne Tracker und ohne Fiat-Zahlungen. Deine Wallet signiert jede Transaktion.',
    verifyWalletWarning: 'Prüfe Netzwerk, Vertrag/Tag und jedes Zeichen der Adresse in deiner Wallet vor dem Signieren.',
    supportCreator: 'Diesen Creator unterstützen',
    addressValid: 'Adresse für das ausgewählte Netzwerk validiert.',
    addressInvalid: 'Adresse entspricht nicht dem Netzwerk oder der Prüfsumme.',
  },
  ja: {
    tagline: 'クリエイターを直接支援。仲介者なし。',
    generateWidget: 'ウィジェットを生成',
    copyCode: 'コードをコピー',
    downloadStandalone: 'スタンドアロンHTMLをダウンロード',
    maintainerNote: '任意のGhosTipメンテナー支援：選択資産の正確に0.0055単位（クリエイター寄付に追加、明示的同意と検証済みアドレスが必要）。',
    nonCustodialNotice: '暗号資産専用・ノンカストディアル・トラッカーなし・法定通貨決済なし。送金署名は常にあなたのウォレットで行います。',
    verifyWalletWarning: '署名前に必ずネットワーク、コントラクト/タグ、およびアドレスの全文字をウォレット上で確認してください。',
    supportCreator: 'このクリエイターを支援',
    addressValid: '選択されたネットワークのアドレス検証に成功しました。',
    addressInvalid: 'アドレスのネットワークまたはチェックサム検証に失敗しました。',
  },
});

export function t(locale: string, key: keyof I18nStrings): string {
  const dict = DICTIONARY[(locale as Locale)] ?? DICTIONARY.en;
  return dict[key];
}

export interface ThemeSpec {
  id: string;
  label: string;
  bg: string;
  cardBg: string;
  fg: string;
  muted: string;
  accent: string;
  border: string;
}

export const THEMES: Readonly<Record<string, ThemeSpec>> = Object.freeze({
  'midnight-cipher': {
    id: 'midnight-cipher',
    label: 'Midnight Cipher (Default Dark)',
    bg: '#091317',
    cardBg: '#122227',
    fg: '#e8f2f3',
    muted: '#a5bec0',
    accent: '#88ebbf',
    border: '#29444a',
  },
  'emerald-vault': {
    id: 'emerald-vault',
    label: 'Emerald Vault',
    bg: '#061510',
    cardBg: '#0d261d',
    fg: '#e7f8f0',
    muted: '#9ec5b5',
    accent: '#5be4a8',
    border: '#245242',
  },
  'high-contrast': {
    id: 'high-contrast',
    label: 'High Contrast (WCAG AAA)',
    bg: '#000000',
    cardBg: '#000000',
    fg: '#ffffff',
    muted: '#e0e0e0',
    accent: '#8fffe0',
    border: '#ffffff',
  },
  'paper-light': {
    id: 'paper-light',
    label: 'Paper Light',
    bg: '#f4f8f8',
    cardBg: '#ffffff',
    fg: '#0d1b1e',
    muted: '#3e5559',
    accent: '#0f7657',
    border: '#bdd0d2',
  },
});

export interface ReceiptRecord extends DonationReceipt {
  note?: string;
  campaignId?: string;
}

export interface CoinAccountingSummary {
  assetId: AssetId;
  networkId: string;
  finalizedCount: number;
  confirmedCount: number;
  pendingCount: number;
  reorgedCount: number;
  finalizedAtomic: string;
  finalizedDecimal: string;
  confirmedAtomic: string;
  confirmedDecimal: string;
}

export function summarizeAccounting(receipts: readonly ReceiptRecord[]): CoinAccountingSummary[] {
  const map = new Map<string, {
    assetId: AssetId;
    networkId: string;
    decimals: number;
    finalizedCount: number;
    confirmedCount: number;
    pendingCount: number;
    reorgedCount: number;
    finalizedSum: bigint;
    confirmedSum: bigint;
  }>();

  for (const r of receipts) {
    const key = `${r.assetId}@${r.networkId}`;
    const asset = getAsset(r.assetId);
    const decimals = asset?.decimals ?? 8;
    let bucket = map.get(key);
    if (!bucket) {
      bucket = {
        assetId: r.assetId,
        networkId: r.networkId,
        decimals,
        finalizedCount: 0,
        confirmedCount: 0,
        pendingCount: 0,
        reorgedCount: 0,
        finalizedSum: 0n,
        confirmedSum: 0n,
      };
      map.set(key, bucket);
    }
    const amt = BigInt(r.verifiedAmountAtomic || '0');
    if (r.status === 'finalized') {
      bucket.finalizedCount += 1;
      bucket.finalizedSum += amt;
    } else if (r.status === 'confirmed') {
      bucket.confirmedCount += 1;
      bucket.confirmedSum += amt;
    } else if (r.status === 'reorged') {
      bucket.reorgedCount += 1;
    } else {
      bucket.pendingCount += 1;
    }
  }

  return Array.from(map.values())
    .sort((a, b) => `${a.assetId}@${a.networkId}`.localeCompare(`${b.assetId}@${b.networkId}`))
    .map((b) => ({
      assetId: b.assetId,
      networkId: b.networkId,
      finalizedCount: b.finalizedCount,
      confirmedCount: b.confirmedCount,
      pendingCount: b.pendingCount,
      reorgedCount: b.reorgedCount,
      finalizedAtomic: b.finalizedSum.toString(),
      finalizedDecimal: formatAtomicToDecimal(b.finalizedSum, b.decimals),
      confirmedAtomic: b.confirmedSum.toString(),
      confirmedDecimal: formatAtomicToDecimal(b.confirmedSum, b.decimals),
    }));
}

function csvSafeCell(value: unknown): string {
  let s = String(value ?? '');
  // Neutralize spreadsheet CSV formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  if (/[",\n\r]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

export function exportReceiptsCsv(receipts: readonly ReceiptRecord[]): string {
  const header = [
    'receiptId',
    'intentId',
    'assetId',
    'networkId',
    'contractOrMint',
    'recipient',
    'amountDecimal',
    'amountAtomic',
    'status',
    'confirmations',
    'txHash',
    'issuedAtIso',
    'campaignId',
    'note',
  ].join(',');

  const rows = receipts.map((r) => {
    const decimals = getAsset(r.assetId)?.decimals ?? 8;
    const dec = formatAtomicToDecimal(r.verifiedAmountAtomic || '0', decimals);
    return [
      r.receiptId,
      r.intentId,
      r.assetId,
      r.networkId,
      r.contractOrMint ?? '',
      r.recipient,
      dec,
      r.verifiedAmountAtomic,
      r.status,
      r.confirmations,
      r.txHash,
      r.issuedAtIso,
      r.campaignId ?? '',
      r.note ?? '',
    ]
      .map(csvSafeCell)
      .join(',');
  });

  return [header, ...rows].join('\n') + '\n';
}

export function exportTaxLedgerCsv(receipts: readonly ReceiptRecord[]): string {
  const finalized = receipts.filter((r) => r.status === 'finalized');
  const preamble = '# Informational coin-level ledger exported by GhosTip (no fiat FX valuation implied; consult a qualified tax advisor)\n';
  const header = 'dateUtc,type,asset,network,quantity,atomicUnits,txHash,recipient,notes';
  const rows = finalized.map((r) => {
    const decimals = getAsset(r.assetId)?.decimals ?? 8;
    return [
      r.issuedAtIso,
      'CREATOR_DONATION_IN',
      r.assetId,
      r.networkId,
      formatAtomicToDecimal(r.verifiedAmountAtomic, decimals),
      r.verifiedAmountAtomic,
      r.txHash,
      r.recipient,
      r.note ?? '',
    ]
      .map(csvSafeCell)
      .join(',');
  });
  return preamble + [header, ...rows].join('\n') + '\n';
}

export interface EncryptedDashboardBlob {
  schema: 'ghostip.encrypted-dashboard.v1';
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
}

const DASHBOARD_KDF_ITERATIONS = 310_000;

async function deriveDashboardKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return globalThis.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptDashboardState<T>(state: T, passphrase: string): Promise<EncryptedDashboardBlob> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Passphrase must be at least 8 characters.');
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const key = await deriveDashboardKey(passphrase, salt, DASHBOARD_KDF_ITERATIONS);
  const pt = new TextEncoder().encode(JSON.stringify(state));
  const ct = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt);
  return {
    schema: 'ghostip.encrypted-dashboard.v1',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: DASHBOARD_KDF_ITERATIONS,
    saltB64: base64.encode(salt),
    ivB64: base64.encode(iv),
    ciphertextB64: base64.encode(new Uint8Array(ct)),
  };
}

export async function decryptDashboardState<T = unknown>(
  blob: EncryptedDashboardBlob,
  passphrase: string
): Promise<T> {
  if (!blob || blob.schema !== 'ghostip.encrypted-dashboard.v1' || blob.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported encrypted dashboard backup format.');
  }
  if (!Number.isInteger(blob.iterations) || blob.iterations < 100_000) {
    throw new Error('Refusing weak KDF iteration count.');
  }
  const key = await deriveDashboardKey(passphrase, base64.decode(blob.saltB64), blob.iterations);
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64.decode(blob.ivB64) as BufferSource },
    key,
    base64.decode(blob.ciphertextB64) as BufferSource
  );
  return JSON.parse(new TextDecoder().decode(pt)) as T;
}
