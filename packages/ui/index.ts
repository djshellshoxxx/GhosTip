import { checkMemoField, cleanUriText, getAsset, getSupportedPair, validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { formatAtomicToDecimal } from '../core/index.ts';
import { canonicalTxKey } from '../receipts/index.ts';
import type { DonationReceipt, VerificationStatus } from '../receipts/index.ts';

export * from './vault.ts';

export const SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'ja'] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];

export interface I18nStrings {
  tagline: string;
  heroDesc: string;
  studioHeading: string;
  donateHeading: string;
  dashboardHeading: string;
  ecosysHeading: string;
  privacyHeading: string;
  generateWidget: string;
  copyCode: string;
  downloadStandalone: string;
  maintainerNote: string;
  nonCustodialNotice: string;
  verifyWalletWarning: string;
  supportCreator: string;
  addressValid: string;
  addressInvalid: string;
  studioStep1: string;
  studioStep2: string;
  loadCheckout: string;
  preparePaymentHeading: string;
  reviewBeforeSend: string;
  preparePaymentBtn: string;
  copyAddressBtn: string;
  copyTagBtn: string;
  partialTranslation: string;
}

const I18N_KEYS: readonly (keyof I18nStrings)[] = [
  'tagline', 'heroDesc', 'studioHeading', 'donateHeading', 'dashboardHeading', 'ecosysHeading',
  'privacyHeading', 'generateWidget', 'copyCode', 'downloadStandalone', 'maintainerNote',
  'nonCustodialNotice', 'verifyWalletWarning', 'supportCreator', 'addressValid', 'addressInvalid',
  'studioStep1', 'studioStep2', 'loadCheckout', 'preparePaymentHeading', 'reviewBeforeSend',
  'preparePaymentBtn', 'copyAddressBtn', 'copyTagBtn', 'partialTranslation',
];

const I18N_ROWS: Readonly<Record<Locale, readonly string[]>> = {
  en: [
    'Support creators. Not gatekeepers.',
    'Paste your public wallet address, verify your network, copy one HTML block, and receive direct cryptocurrency support on any website. No fiat rails, no platform custody, no account, no CLI, no remote CDN.',
    'Paste public address. Copy code. Paste on your site.',
    'Verify recipient, authorize in your own wallet',
    'Independent receipt verification & encrypted local accounting',
    'Private credentials, encrypted content, splits & Quadratic Funding',
    'Fail-closed privacy policy & verifiable secp256k1 ZK proofs',
    'Generate Widget',
    'Copy Code',
    'Download Standalone HTML',
    'Optional GhosTip maintainer contribution: exactly 0.0055 units of the selected asset (additional to creator donation, requires explicit consent and verified owner address).',
    'Crypto-only, non-custodial, zero trackers, zero fiat rails. Your wallet signs every transfer.',
    'Always verify the network, contract/tag, and every character of the address in your wallet before signing.',
    'Support this creator',
    'Address validated for exact network.',
    'Address failed network or checksum validation.',
    '1. Where should supporters send money?',
    '2. Check, then copy your code',
    'Load into Donor Checkout',
    'Prepare Payment Request',
    'Review before you send',
    'Prepare Verified Payment Request',
    'Copy Verified Public Address',
    'Copy Destination Tag',
    'Only part of this page is translated: the section headings, the main buttons and the safety notices below. Everything else stays in English.',
  ],
  es: [
    'Apoya a creadores. Sin intermediarios.',
    'Pega tu dirección pública, verifica tu red, copia un bloque HTML y recibe apoyo directo en criptomonedas en cualquier sitio web. Sin dinero fiat, sin custodia, sin cuenta ni CDN remoto.',
    'Pega tu dirección pública. Copia el código. Pégalo en tu sitio.',
    'Verifica al destinatario y autoriza en tu propia cartera',
    'Verificación independiente de recibos y contabilidad local cifrada',
    'Credenciales privadas, contenido cifrado, repartos y Financiación Cuadrática',
    'Política de privacidad fail-closed y pruebas ZK secp256k1 verificables',
    'Generar Widget',
    'Copiar Código',
    'Descargar HTML Independiente',
    'Contribución opcional al mantenedor de GhosTip: exactamente 0.0055 unidades del activo seleccionado (adicional a la donación al creador; requiere consentimiento explícito).',
    'Solo criptomonedas, sin custodia, sin rastreadores y sin pagos fiat. Tu cartera firma cada transferencia.',
    'Verifica siempre la red, el contrato/etiqueta y cada carácter de la dirección en tu cartera antes de firmar.',
    'Apoyar a este creador',
    'Dirección validada para la red seleccionada.',
    'La dirección no superó la validación de red o suma de verificación.',
    '1. ¿Dónde deben enviar el apoyo?',
    '2. Revisa y copia tu código',
    'Cargar en el pago',
    'Preparar solicitud de pago',
    'Revisa antes de enviar',
    'Preparar solicitud verificada',
    'Copiar dirección pública verificada',
    'Copiar etiqueta de destino',
    'Solo una parte de esta página está traducida: los títulos de sección, los botones principales y los avisos de seguridad de abajo. El resto sigue en inglés.',
  ],
  fr: [
    'Soutenez les créateurs. Pas les intermédiaires.',
    'Collez votre adresse publique, vérifiez votre réseau, copiez un bloc HTML et recevez des dons directs en cryptomonnaie sur n’importe quel site. Sans fiat, sans garde de fonds, sans compte ni CDN.',
    'Collez l’adresse publique. Copiez le code. Collez-le sur votre site.',
    'Vérifiez le destinataire, autorisez dans votre propre portefeuille',
    'Vérification indépendante des reçus et comptabilité locale chiffrée',
    'Justificatifs privés, contenu chiffré, partages et Financement Quadratique',
    'Politique de confidentialité stricte et preuves ZK secp256k1 vérifiables',
    'Générer le Widget',
    'Copier le Code',
    'Télécharger HTML Autonome',
    'Contribution facultative au mainteneur GhosTip : exactement 0.0055 unité de l’actif sélectionné (en plus du don au créateur, avec consentement explicite).',
    'Crypto uniquement, non-custodial, sans traceurs ni monnaie fiat. Votre portefeuille signe chaque transfert.',
    'Vérifiez toujours le réseau, le contrat/tag et chaque caractère de l’adresse dans votre portefeuille avant de signer.',
    'Soutenir ce créateur',
    'Adresse validée pour le réseau exact.',
    'Échec de validation réseau ou de somme de contrôle.',
    '1. Où vos soutiens doivent-ils envoyer ?',
    '2. Vérifiez, puis copiez votre code',
    'Charger dans le paiement',
    'Préparer la demande de paiement',
    'Vérifiez avant d’envoyer',
    'Préparer la demande vérifiée',
    'Copier l’adresse publique vérifiée',
    'Copier le tag de destination',
    'Seule une partie de cette page est traduite : les titres de section, les boutons principaux et les avis de sécurité ci-dessous. Le reste reste en anglais.',
  ],
  de: [
    'Unterstütze Kreative. Keine Gatekeeper.',
    'Öffentliche Wallet-Adresse einfügen, Netzwerk prüfen, einen HTML-Block kopieren und direkte Krypto-Unterstützung auf jeder Website erhalten. Kein Fiat, keine Verwahrung, kein Konto, kein Remote-CDN.',
    'Öffentliche Adresse einfügen. Code kopieren. Auf deiner Website einfügen.',
    'Empfänger prüfen, in der eigenen Wallet autorisieren',
    'Unabhängige Belegprüfung & verschlüsselte lokale Buchhaltung',
    'Private Zugangsdaten, verschlüsselte Inhalte, Splits & Quadratic Funding',
    'Fail-closed Datenschutzrichtlinie & verifizierbare secp256k1-ZK-Beweise',
    'Widget erstellen',
    'Code kopieren',
    'Eigenständiges HTML herunterladen',
    'Optionale GhosTip-Maintainer-Unterstützung: exakt 0.0055 Einheiten des gewählten Assets (zusätzlich zur Spende, nur mit ausdrücklicher Zustimmung).',
    'Nur Krypto, Non-Custodial, ohne Tracker und ohne Fiat-Zahlungen. Deine Wallet signiert jede Transaktion.',
    'Prüfe Netzwerk, Vertrag/Tag und jedes Zeichen der Adresse in deiner Wallet vor dem Signieren.',
    'Diesen Creator unterstützen',
    'Adresse für das ausgewählte Netzwerk validiert.',
    'Adresse entspricht nicht dem Netzwerk oder der Prüfsumme.',
    '1. Wohin sollen Unterstützer senden?',
    '2. Prüfen und Code kopieren',
    'In den Checkout laden',
    'Zahlungsanfrage vorbereiten',
    'Vor dem Senden prüfen',
    'Geprüfte Zahlungsanfrage erstellen',
    'Geprüfte öffentliche Adresse kopieren',
    'Destination-Tag kopieren',
    'Nur ein Teil dieser Seite ist übersetzt: die Abschnittsüberschriften, die wichtigsten Schaltflächen und die Sicherheitshinweise unten. Alles andere bleibt Englisch.',
  ],
  ja: [
    'クリエイターを直接支援。仲介者なし。',
    '公開アドレスを貼り付け、ネットワークを検証し、HTMLコードを1つコピーするだけで任意のWebサイトで暗号資産の直接支援を受け取れます。法定通貨・カストディ・アカウント・外部CDNは不要です。',
    '公開アドレスを貼り付け、コードをコピーしてサイトに配置。',
    '受取先を確認し、ご自身のウォレットで承認してください',
    '独立した受領証拠の検証と暗号化ローカル会計',
    '秘密クレデンシャル・暗号化コンテンツ・分配・二次資金調達 (QF)',
    'フェイルクローズドのプライバシー方針と検証可能な secp256k1 ZK 証明',
    'ウィジェットを生成',
    'コードをコピー',
    'スタンドアロンHTMLをダウンロード',
    '任意のGhosTipメンテナー支援：選択資産の正確に0.0055単位（クリエイター寄付に追加、明示的同意と検証済みアドレスが必要）。',
    '暗号資産専用・ノンカストディアル・トラッカーなし・法定通貨決済なし。送金署名は常にあなたのウォレットで行います。',
    '署名前に必ずネットワーク、コントラクト/タグ、およびアドレスの全文字をウォレット上で確認してください。',
    'このクリエイターを支援',
    '選択されたネットワークのアドレス検証に成功しました。',
    'アドレスのネットワークまたはチェックサム検証に失敗しました。',
    '1. 支援の受取先を設定',
    '2. 内容を確認してコードをコピー',
    '寄付チェックアウトに読み込む',
    '支払いリクエストを作成',
    '送信前の確認',
    '検証済み支払いリクエストを作成',
    '検証済み公開アドレスをコピー',
    '宛先タグをコピー',
    'このページは一部のみ翻訳されています：セクション見出し、主なボタン、下の安全上の注意。それ以外は英語のままです。',
  ],
};

export function t(locale: string, key: keyof I18nStrings): string {
  const row = I18N_ROWS[locale as Locale] ?? I18N_ROWS.en;
  return row[I18N_KEYS.indexOf(key)]!;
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
  /** Sample/fixture receipts for this pair. Never part of any amount or count below; present only when above 0. */
  sampleCount?: number;
  finalizedCount: number;
  confirmedCount: number;
  pendingCount: number;
  reorgedCount: number;
  finalizedAtomic: string;
  finalizedDecimal: string;
  confirmedAtomic: string;
  confirmedDecimal: string;
}

/** Note prefix that marks a receipt as a fixture: its hash is made up and no chain was consulted. */
export const SAMPLE_RECEIPT_NOTE = 'SAMPLE FIXTURE - not a real transaction (no chain was consulted)';

/**
 * True for receipts created from the built-in sample evidence. They are never money: no totals, CSV or JSON exports.
 * The vault and the encrypted backup still carry them (flagged), so a restore shows the dry run again.
 */
export function isSampleReceipt(r: Pick<ReceiptRecord, 'note'>): boolean {
  return typeof r.note === 'string' && r.note.startsWith('SAMPLE FIXTURE');
}

/**
 * One on-chain transaction is one payment, however many records mention it (a re-clicked verify button, an imported
 * vault or backup). The first record of each network + canonical hash wins; later ones are ignored for money.
 */
function uniqueByTransaction<T extends ReceiptRecord>(receipts: readonly T[]): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const r of receipts) {
    const key = canonicalTxKey(String(r.networkId ?? ''), String(r.txHash ?? ''));
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

function receiptScale(r: ReceiptRecord): { decimals: number; atomic: bigint } {
  return {
    decimals: getSupportedPair(r.assetId, r.networkId)?.decimals ?? getAsset(r.assetId)?.decimals ?? 8,
    atomic: /^\d+$/.test(String(r.verifiedAmountAtomic ?? '')) ? BigInt(r.verifiedAmountAtomic) : 0n,
  };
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
    sampleCount: number;
    finalizedSum: bigint;
    confirmedSum: bigint;
  }>();

  const real = uniqueByTransaction(receipts.filter((r) => !isSampleReceipt(r)));
  for (const r of [...real, ...receipts.filter(isSampleReceipt)]) {
    const key = `${r.assetId}@${r.networkId}`;
    const { decimals, atomic } = receiptScale(r);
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
        sampleCount: 0,
        finalizedSum: 0n,
        confirmedSum: 0n,
      };
      map.set(key, bucket);
    }
    if (isSampleReceipt(r)) {
      bucket.sampleCount += 1;
    } else if (r.status === 'finalized') {
      bucket.finalizedCount += 1;
      bucket.finalizedSum += atomic;
    } else if (r.status === 'confirmed') {
      bucket.confirmedCount += 1;
      bucket.confirmedSum += atomic;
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
      ...(b.sampleCount > 0 ? { sampleCount: b.sampleCount } : {}),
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
  const header = 'receiptId,intentId,assetId,networkId,contractOrMint,recipient,amountDecimal,amountAtomic,status,confirmations,txHash,issuedAtIso,campaignId,note';
  const rows = receipts.filter((r) => !isSampleReceipt(r)).map((r) => {
    const { decimals, atomic } = receiptScale(r);
    return [
      r.receiptId,
      r.intentId,
      r.assetId,
      r.networkId,
      r.contractOrMint ?? '',
      r.recipient,
      formatAtomicToDecimal(atomic, decimals),
      atomic.toString(),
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
  const finalized = uniqueByTransaction(receipts.filter((r) => r.status === 'finalized' && !isSampleReceipt(r)));
  const preamble = '# Informational coin-level ledger exported by GhosTip (no fiat FX valuation implied; consult a qualified tax advisor)\n';
  const header = 'dateUtc,type,asset,network,quantity,atomicUnits,txHash,recipient,notes';
  const rows = finalized.map((r) => {
    const { decimals, atomic } = receiptScale(r);
    return [
      r.issuedAtIso,
      'CREATOR_DONATION_IN',
      r.assetId,
      r.networkId,
      formatAtomicToDecimal(atomic, decimals),
      atomic.toString(),
      r.txHash,
      r.recipient,
      r.note ?? '',
    ]
      .map(csvSafeCell)
      .join(',');
  });
  return preamble + [header, ...rows].join('\n') + '\n';
}

export interface VaultProfileTarget {
  assetId: AssetId;
  networkId: string;
  address: string;
  destinationTag?: string;
  requireDestinationTag?: boolean;
  memo?: string;
}

export interface ValidatedVaultPayload {
  receipts: ReceiptRecord[];
  replayClaims: Array<[string, string]>;
  profileTargets: VaultProfileTarget[];
  signedProfile: unknown | null;
  legacyRequireTagKeys: string[];
  skipped: {
    receipts: number;
    replayClaims: number;
    profileTargets: number;
  };
  warnings: string[];
}

const VAULT_BAD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const RECEIPT_STATUSES = new Set<VerificationStatus>(['unverified', 'observed', 'confirmed', 'finalized', 'reorged', 'failed']);
const POS_INT_RE = /^[1-9]\d{0,77}$/;
const NONNEG_INT_RE = /^(?:0|[1-9]\d{0,77})$/;
const CTRL_RE = /[\u0000-\u001f\u007f]/;

const isRec = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown, max: number, min = 1): v is string => typeof v === 'string' && v.trim().length >= min && v.length <= max;

function assertSafeVaultTree(val: unknown, depth = 0): void {
  if (depth > 32) throw new Error('Vault payload exceeds maximum nesting depth.');
  if (!val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (const item of val) assertSafeVaultTree(item, depth + 1);
    return;
  }
  const proto = Object.getPrototypeOf(val);
  if (proto !== Object.prototype && proto !== null) throw new Error('Vault payload must contain plain JSON objects only.');
  for (const k of Object.getOwnPropertyNames(val)) {
    if (VAULT_BAD_KEYS.has(k)) throw new Error(`Prohibited prototype-pollution key "${k}" in vault payload.`);
    assertSafeVaultTree((val as Record<string, unknown>)[k], depth + 1);
  }
}

function checkReceipt(raw: unknown): ReceiptRecord | null {
  if (!isRec(raw)) return null;
  const {
    schema, receiptId, intentId, assetId, networkId, recipient, contractOrMint: cm,
    expectedAmountAtomic, verifiedAmountAtomic, txHash, confirmations, status,
    issuedAtIso, maintainerAuthorized, maintainerAmountAtomic, note, campaignId,
  } = raw;
  if (schema !== 'ghostip.receipt.v1' || !isStr(receiptId, 128) || !isStr(intentId, 128) || !isStr(assetId, 16) || !isStr(networkId, 80)) return null;
  const pair = getSupportedPair(assetId, networkId);
  if (!pair || !isStr(recipient, 140) || !validateAddressForPair(pair.assetId, pair.networkId, { address: recipient }).valid) return null;
  let contractOrMint: string | undefined;
  if (pair.contractOrMint) {
    if (cm !== undefined) {
      if (typeof cm !== 'string' || cm.toLowerCase() !== pair.contractOrMint.toLowerCase()) return null;
      contractOrMint = pair.contractOrMint;
    }
  } else if (cm !== undefined && cm !== '') return null;
  if (
    typeof expectedAmountAtomic !== 'string' || !POS_INT_RE.test(expectedAmountAtomic) ||
    typeof verifiedAmountAtomic !== 'string' || !POS_INT_RE.test(verifiedAmountAtomic) ||
    !isStr(txHash, 128, 16) ||
    typeof confirmations !== 'number' || !Number.isSafeInteger(confirmations) || confirmations < 0 ||
    typeof status !== 'string' || !RECEIPT_STATUSES.has(status as VerificationStatus) ||
    typeof issuedAtIso !== 'string' || Number.isNaN(Date.parse(issuedAtIso)) ||
    typeof maintainerAuthorized !== 'boolean' ||
    typeof maintainerAmountAtomic !== 'string' || !NONNEG_INT_RE.test(maintainerAmountAtomic) ||
    (note !== undefined && (typeof note !== 'string' || note.length > 500)) ||
    (campaignId !== undefined && (typeof campaignId !== 'string' || campaignId.length > 128))
  ) return null;
  const out: ReceiptRecord = {
    schema: 'ghostip.receipt.v1',
    receiptId: receiptId.trim(),
    intentId: intentId.trim(),
    assetId: pair.assetId,
    networkId: pair.networkId,
    recipient: recipient.trim(),
    expectedAmountAtomic,
    verifiedAmountAtomic,
    txHash: txHash.trim(),
    confirmations,
    status: status as VerificationStatus,
    issuedAtIso,
    maintainerAuthorized,
    maintainerAmountAtomic,
  };
  if (contractOrMint !== undefined) out.contractOrMint = contractOrMint;
  if (note !== undefined) out.note = note;
  if (campaignId !== undefined) out.campaignId = campaignId;
  return out;
}

function checkTarget(raw: unknown, legacySet: ReadonlySet<string>): VaultProfileTarget | null {
  if (!isRec(raw)) return null;
  const { assetId, networkId, address, destinationTag: rt, requireDestinationTag: rr, memo: rm } = raw;
  if (!isStr(assetId, 16) || !isStr(networkId, 80) || !isStr(address, 140)) return null;
  const pair = getSupportedPair(assetId, networkId);
  if (!pair) return null;
  let destinationTag: string | undefined;
  if (rt !== undefined && rt !== null) {
    if (typeof rt === 'number') {
      if (!Number.isInteger(rt) || rt < 0 || rt > 4294967295) return null;
      destinationTag = String(rt);
    } else if (typeof rt === 'string') {
      if (rt.trim().length > 16) return null;
      destinationTag = rt.trim() || undefined;
    } else return null;
  }
  let reqTag = false;
  if (rr !== undefined && rr !== null) {
    if (typeof rr !== 'boolean') return null;
    reqTag = rr;
  }
  let memo: string | undefined;
  if (rm !== undefined && rm !== null) {
    if (checkMemoField(rm) !== undefined) return null;
    memo = cleanUriText(rm as string, 120, 'memo') || undefined;
  }
  const check = validateAddressForPair(pair.assetId, pair.networkId, { address, destinationTag, memo, ...(reqTag ? { requireDestinationTag: true } : {}) });
  if (!check.valid || !check.normalizedAddress) return null;
  const norm = check.normalizedAddress;
  if (
    pair.assetId === 'XRP' && !reqTag &&
    (legacySet.has(`XRP|${pair.networkId}|${norm}`) || legacySet.has(`XRP|${pair.networkId}|${address.trim()}`)) &&
    validateAddressForPair('XRP', pair.networkId, { address: norm, destinationTag, memo, requireDestinationTag: true }).valid
  ) reqTag = true;
  const out: VaultProfileTarget = { assetId: pair.assetId, networkId: pair.networkId, address: norm };
  if (destinationTag !== undefined) out.destinationTag = destinationTag;
  if (reqTag) out.requireDestinationTag = true;
  if (memo !== undefined) out.memo = memo;
  return out;
}

function filterVaultArray<T>(raw: unknown, check: (item: unknown) => T | null): [T[], number] {
  const out: T[] = [];
  let skipped = 0;
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const ok = check(item);
      if (ok !== null) out.push(ok); else skipped++;
    }
  } else if (raw !== undefined) skipped++;
  return [out, skipped];
}

/**
 * Validates a decrypted dashboard vault snapshot before restoring UI state (SECURITY_AUDIT_REPORT §6.3).
 * Throws on non-object roots, unsupported schemas, or prototype-pollution keys; filters invalid entries
 * out of receipts, replayClaims and profileTargets while reporting non-fatal warnings for skipped items.
 */
export function validateVaultPayload(raw: unknown): ValidatedVaultPayload {
  if (!isRec(raw)) throw new Error('Vault payload must be a plain object.');
  assertSafeVaultTree(raw);
  if (raw.schema !== undefined && raw.schema !== 'ghostip.dashboard.v1') throw new Error('Unsupported vault payload schema.');
  const warnings: string[] = [];
  const [receipts, skipReceipts] = filterVaultArray(raw.receipts, checkReceipt);
  const [replayClaims, skipClaims] = filterVaultArray<[string, string]>(raw.replayClaims, (e) =>
    Array.isArray(e) && e.length === 2 && isStr(e[0], 256) && isStr(e[1], 128) && !CTRL_RE.test(e[0]) && !CTRL_RE.test(e[1])
      ? [e[0].trim(), e[1].trim()]
      : null
  );
  const legacyRequireTagKeys = Array.isArray(raw.requireTagKeys) ? raw.requireTagKeys.filter((k): k is string => isStr(k, 299)) : [];
  const legacySet = new Set(legacyRequireTagKeys);
  const [profileTargets, skipTargets] = filterVaultArray(raw.profileTargets, (item) => checkTarget(item, legacySet));
  let signedProfile: unknown | null = null;
  if (raw.signedProfile !== undefined && raw.signedProfile !== null) {
    if (isRec(raw.signedProfile)) signedProfile = raw.signedProfile;
    else warnings.push('Ignored malformed signed profile entry in vault.');
  }
  if (skipReceipts > 0) warnings.push(`Skipped ${skipReceipts} corrupt receipt(s).`);
  if (skipClaims > 0) warnings.push(`Skipped ${skipClaims} corrupt replay claim(s).`);
  if (skipTargets > 0) warnings.push(`Skipped ${skipTargets} invalid profile target(s).`);
  return {
    receipts,
    replayClaims,
    profileTargets,
    signedProfile,
    legacyRequireTagKeys,
    skipped: { receipts: skipReceipts, replayClaims: skipClaims, profileTargets: skipTargets },
    warnings,
  };
}

