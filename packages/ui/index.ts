import { checkMemoField, cleanUriText, getAsset, getSupportedPair, validateAddressForPair } from '../registry/index.ts';
import type { AssetId } from '../registry/index.ts';
import { formatAtomicToDecimal } from '../core/index.ts';
import { canonicalTxKey } from '../receipts/index.ts';
import type { DonationReceipt, VerificationStatus } from '../receipts/index.ts';

import { decryptAnyEncryptedBackup } from './vault.ts';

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

const I18N_PACKED: Readonly<Record<Locale, string>> = {
  en: `Support creators. Not gatekeepers.
Paste your public wallet address, verify your network, copy one HTML block, and receive direct cryptocurrency support on any website. No fiat rails, no platform custody, no account, no CLI, no remote CDN.
Paste public address. Copy code. Paste on your site.
Verify recipient, authorize in your own wallet
Independent receipt verification & encrypted local accounting
Private credentials, encrypted content, splits & Quadratic Funding
Fail-closed privacy policy & verifiable secp256k1 ZK proofs
Generate Widget
Copy Code
Download Standalone HTML
Optional GhosTip maintainer contribution: exactly 0.0055 units of the selected asset (additional to creator donation, requires explicit consent and verified owner address).
Crypto-only, non-custodial, zero trackers, zero fiat rails. Your wallet signs every transfer.
Always verify the network, contract/tag, and every character of the address in your wallet before signing.
Support this creator
Address validated for exact network.
Address failed network or checksum validation.
1. Where should supporters send money?
2. Check, then copy your code
Load into Donor Checkout
Prepare Payment Request
Review before you send
Prepare Verified Payment Request
Copy Verified Public Address
Copy Destination Tag
Only part of this page is translated: the section headings, the main buttons and the safety notices below. Everything else stays in English.`,
  es: `Apoya a creadores. Sin intermediarios.
Pega tu dirección pública, verifica tu red, copia un bloque HTML y recibe apoyo directo en criptomonedas en cualquier sitio web. Sin dinero fiat, sin custodia, sin cuenta ni CDN remoto.
Pega tu dirección pública. Copia el código. Pégalo en tu sitio.
Verifica al destinatario y autoriza en tu propia cartera
Verificación independiente de recibos y contabilidad local cifrada
Credenciales privadas, contenido cifrado, repartos y Financiación Cuadrática
Política de privacidad fail-closed y pruebas ZK secp256k1 verificables
Generar Widget
Copiar Código
Descargar HTML Independiente
Contribución opcional al mantenedor de GhosTip: exactamente 0.0055 unidades del activo seleccionado (adicional a la donación al creador; requiere consentimiento explícito).
Solo criptomonedas, sin custodia, sin rastreadores y sin pagos fiat. Tu cartera firma cada transferencia.
Verifica siempre la red, el contrato/etiqueta y cada carácter de la dirección en tu cartera antes de firmar.
Apoyar a este creador
Dirección validada para la red seleccionada.
La dirección no superó la validación de red o suma de verificación.
1. ¿Dónde deben enviar el apoyo?
2. Revisa y copia tu código
Cargar en el pago
Preparar solicitud de pago
Revisa antes de enviar
Preparar solicitud verificada
Copiar dirección pública verificada
Copiar etiqueta de destino
Solo una parte de esta página está traducida: los títulos de sección, los botones principales y los avisos de seguridad de abajo. El resto sigue en inglés.`,
  fr: `Soutenez les créateurs. Pas les intermédiaires.
Collez votre adresse publique, vérifiez votre réseau, copiez un bloc HTML et recevez des dons directs en cryptomonnaie sur n’importe quel site. Sans fiat, sans garde de fonds, sans compte ni CDN.
Collez l’adresse publique. Copiez le code. Collez-le sur votre site.
Vérifiez le destinataire, autorisez dans votre propre portefeuille
Vérification indépendante des reçus et comptabilité locale chiffrée
Justificatifs privés, contenu chiffré, partages et Financement Quadratique
Politique de confidentialité stricte et preuves ZK secp256k1 vérifiables
Générer le Widget
Copier le Code
Télécharger HTML Autonome
Contribution facultative au mainteneur GhosTip : exactement 0.0055 unité de l’actif sélectionné (en plus du don au créateur, avec consentement explicite).
Crypto uniquement, non-custodial, sans traceurs ni monnaie fiat. Votre portefeuille signe chaque transfert.
Vérifiez toujours le réseau, le contrat/tag et chaque caractère de l’adresse dans votre portefeuille avant de signer.
Soutenir ce créateur
Adresse validée pour le réseau exact.
Échec de validation réseau ou de somme de contrôle.
1. Où vos soutiens doivent-ils envoyer ?
2. Vérifiez, puis copiez votre code
Charger dans le paiement
Préparer la demande de paiement
Vérifiez avant d’envoyer
Préparer la demande vérifiée
Copier l’adresse publique vérifiée
Copier le tag de destination
Seule une partie de cette page est traduite : les titres de section, les boutons principaux et les avis de sécurité ci-dessous. Le reste reste en anglais.`,
  de: `Unterstütze Kreative. Keine Gatekeeper.
Öffentliche Wallet-Adresse einfügen, Netzwerk prüfen, einen HTML-Block kopieren und direkte Krypto-Unterstützung auf jeder Website erhalten. Kein Fiat, keine Verwahrung, kein Konto, kein Remote-CDN.
Öffentliche Adresse einfügen. Code kopieren. Auf deiner Website einfügen.
Empfänger prüfen, in der eigenen Wallet autorisieren
Unabhängige Belegprüfung & verschlüsselte lokale Buchhaltung
Private Zugangsdaten, verschlüsselte Inhalte, Splits & Quadratic Funding
Fail-closed Datenschutzrichtlinie & verifizierbare secp256k1-ZK-Beweise
Widget erstellen
Code kopieren
Eigenständiges HTML herunterladen
Optionale GhosTip-Maintainer-Unterstützung: exakt 0.0055 Einheiten des gewählten Assets (zusätzlich zur Spende, nur mit ausdrücklicher Zustimmung).
Nur Krypto, Non-Custodial, ohne Tracker und ohne Fiat-Zahlungen. Deine Wallet signiert jede Transaktion.
Prüfe Netzwerk, Vertrag/Tag und jedes Zeichen der Adresse in deiner Wallet vor dem Signieren.
Diesen Creator unterstützen
Adresse für das ausgewählte Netzwerk validiert.
Adresse entspricht nicht dem Netzwerk oder der Prüfsumme.
1. Wohin sollen Unterstützer senden?
2. Prüfen und Code kopieren
In den Checkout laden
Zahlungsanfrage vorbereiten
Vor dem Senden prüfen
Geprüfte Zahlungsanfrage erstellen
Geprüfte öffentliche Adresse kopieren
Destination-Tag kopieren
Nur ein Teil dieser Seite ist übersetzt: die Abschnittsüberschriften, die wichtigsten Schaltflächen und die Sicherheitshinweise unten. Alles andere bleibt Englisch.`,
  ja: `クリエイターを直接支援。仲介者なし。
公開アドレスを貼り付け、ネットワークを検証し、HTMLコードを1つコピーするだけで任意のWebサイトで暗号資産の直接支援を受け取れます。法定通貨・カストディ・アカウント・外部CDNは不要です。
公開アドレスを貼り付け、コードをコピーしてサイトに配置。
受取先を確認し、ご自身のウォレットで承認してください
独立した受領証拠の検証と暗号化ローカル会計
秘密クレデンシャル・暗号化コンテンツ・分配・二次資金調達 (QF)
フェイルクローズドのプライバシー方針と検証可能な secp256k1 ZK 証明
ウィジェットを生成
コードをコピー
スタンドアロンHTMLをダウンロード
任意のGhosTipメンテナー支援：選択資産の正確に0.0055単位（クリエイター寄付に追加、明示的同意と検証済みアドレスが必要）。
暗号資産専用・ノンカストディアル・トラッカーなし・法定通貨決済なし。送金署名は常にあなたのウォレットで行います。
署名前に必ずネットワーク、コントラクト/タグ、およびアドレスの全文字をウォレット上で確認してください。
このクリエイターを支援
選択されたネットワークのアドレス検証に成功しました。
アドレスのネットワークまたはチェックサム検証に失敗しました。
1. 支援の受取先を設定
2. 内容を確認してコードをコピー
寄付チェックアウトに読み込む
支払いリクエストを作成
送信前の確認
検証済み支払いリクエストを作成
検証済み公開アドレスをコピー
宛先タグをコピー
このページは一部のみ翻訳されています：セクション見出し、主なボタン、下の安全上の注意。それ以外は英語のままです。`,
};

export function t(locale: string, key: keyof I18nStrings): string {
  return (I18N_PACKED[locale as Locale] ?? I18N_PACKED.en).split('\n')[I18N_KEYS.indexOf(key)]!;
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
  membershipTierId?: string;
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
  /** Present only when at least one finalized real receipt had maintainerAuthorized === true. */
  maintainerAuthorizedCount?: number;
  maintainerTotalAtomic?: string;
  maintainerTotalDecimal?: string;
}

export interface CampaignAccountingSummary extends CoinAccountingSummary {
  campaignId: string;
  membershipTierId?: string;
}

/** Note prefix that marks a receipt as a fixture: its hash is made up and no chain was consulted. */
export const SAMPLE_RECEIPT_NOTE = 'SAMPLE FIXTURE - not a real transaction (no chain was consulted)';

const V1_SCHEMA = 'ghostip.dashboard.v1' as const;
const V2_SCHEMA = 'ghostip.dashboard.v2' as const;
const REC_SCHEMA = 'ghostip.receipt.v1' as const;

const isS = (v: unknown): v is string => typeof v === 'string';
const isA = Array.isArray;
const isRec = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !isA(v);
const isStr = (v: unknown, max: number, min = 1): v is string => isS(v) && v.trim().length >= min && v.length <= max;
const optStr = (v: unknown, max: number): v is string | undefined => v === undefined || (isS(v) && v.length <= max);
const isNumStr = (v: unknown, re: RegExp): v is string => isS(v) && re.test(v);
const isNewer = (a: number, b: number): boolean => Number.isFinite(b) && (!Number.isFinite(a) || b > a);
const mapVals = <T>(m: Map<string, T>): T[] => [...m.values()];
function fail(m: string): never {
  throw new Error(m);
}

/**
 * True for receipts created from the built-in sample evidence. They are never money: no totals, CSV or JSON exports.
 * The vault and the encrypted backup still carry them (flagged), so a restore shows the dry run again.
 */
export function isSampleReceipt(r: Pick<ReceiptRecord, 'note'>): boolean {
  return isS(r.note) && r.note.startsWith('SAMPLE FIXTURE');
}

/**
 * One on-chain transaction is one payment, however many records mention it (a re-clicked verify button, an imported
 * vault or backup). The first record of each network + canonical hash wins; later ones are ignored for money.
 */
function uniqueByTransaction<T extends ReceiptRecord>(receipts: readonly T[]): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const r of receipts) {
    const k = canonicalTxKey(String(r.networkId ?? ''), String(r.txHash ?? ''));
    if (!seen.has(k)) {
      seen.add(k);
      out.push(r);
    }
  }
  return out;
}

const parseUnsignedAtomic = (raw: unknown): bigint => (/^\d+$/.test(String(raw ?? '')) ? BigInt(String(raw)) : 0n);

const receiptScale = (r: ReceiptRecord): [number, bigint] => [
  getSupportedPair(r.assetId, r.networkId)?.decimals ?? getAsset(r.assetId)?.decimals ?? 8,
  parseUnsignedAtomic(r.verifiedAmountAtomic),
];

interface RollupBucket {
  k: string;
  a: AssetId;
  n: string;
  d: number;
  c?: string;
  m?: string;
  f: number;
  cf: number;
  p: number;
  rg: number;
  s: number;
  fs: bigint;
  cs: bigint;
  mn: number;
  ms: bigint;
}

function rollupReceipts(
  receipts: readonly ReceiptRecord[],
  keyFn?: (r: ReceiptRecord) => [string, string?, string?]
): RollupBucket[] {
  const map = new Map<string, RollupBucket>();
  const real = uniqueByTransaction(receipts.filter((r) => !isSampleReceipt(r)));
  for (const r of [...real, ...receipts.filter(isSampleReceipt)]) {
    const [k, c, m] = keyFn ? keyFn(r) : [`${r.assetId}@${r.networkId}`];
    const [d, atom] = receiptScale(r);
    let b = map.get(k);
    if (!b) {
      b = { k, a: r.assetId, n: r.networkId, d, c, m, f: 0, cf: 0, p: 0, rg: 0, s: 0, fs: 0n, cs: 0n, mn: 0, ms: 0n };
      map.set(k, b);
    }
    if (isSampleReceipt(r)) b.s++;
    else if (r.status === 'finalized') {
      b.f++;
      b.fs += atom;
      if (r.maintainerAuthorized === true) {
        b.mn++;
        b.ms += parseUnsignedAtomic(r.maintainerAmountAtomic);
      }
    } else if (r.status === 'confirmed') {
      b.cf++;
      b.cs += atom;
    } else if (r.status === 'reorged') b.rg++;
    else b.p++;
  }
  return mapVals(map).sort((x, y) => x.k.localeCompare(y.k));
}

function formatBucket(b: RollupBucket): CoinAccountingSummary {
  const fmt = formatAtomicToDecimal;
  const d = b.d;
  return {
    assetId: b.a,
    networkId: b.n,
    ...(b.s > 0 ? { sampleCount: b.s } : {}),
    finalizedCount: b.f,
    confirmedCount: b.cf,
    pendingCount: b.p,
    reorgedCount: b.rg,
    finalizedAtomic: '' + b.fs,
    finalizedDecimal: fmt(b.fs, d),
    confirmedAtomic: '' + b.cs,
    confirmedDecimal: fmt(b.cs, d),
    ...(b.mn > 0
      ? { maintainerAuthorizedCount: b.mn, maintainerTotalAtomic: '' + b.ms, maintainerTotalDecimal: fmt(b.ms, d) }
      : {}),
  };
}

export function summarizeAccounting(receipts: readonly ReceiptRecord[]): CoinAccountingSummary[] {
  return rollupReceipts(receipts).map(formatBucket);
}

export function summarizeAccountingByCampaign(receipts: readonly ReceiptRecord[]): CampaignAccountingSummary[] {
  return rollupReceipts(receipts, (r) => {
    const c = (isS(r.campaignId) && r.campaignId.trim()) || 'unassigned';
    const m = (isS(r.membershipTierId) && r.membershipTierId.trim()) || undefined;
    return [`${c}\0${m ?? ''}\0${r.assetId}@${r.networkId}`, c, m];
  }).map((b) => ({
    campaignId: b.c!,
    ...(b.m !== undefined ? { membershipTierId: b.m } : {}),
    ...formatBucket(b),
  }));
}

export function csvSafeCell(value: unknown): string {
  let s = String(value ?? '').replace(/(\r\n|\r|\n)([ \t]*[=+\-@|])/g, "$1'$2");
  if (/^(?:[\t\r\n]|[ \t\r\n\f\v]*[=+\-@|])/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

function buildCsvLines(
  header: string,
  list: readonly ReceiptRecord[],
  cols: (r: ReceiptRecord, dec: string, atom: string) => unknown[]
): string {
  return (
    [
      header,
      ...uniqueByTransaction(list).map((r) => {
        const [d, a] = receiptScale(r);
        return cols(r, formatAtomicToDecimal(a, d), '' + a).map(csvSafeCell).join(',');
      }),
    ].join('\n') + '\n'
  );
}

export function exportReceiptsCsv(receipts: readonly ReceiptRecord[]): string {
  return buildCsvLines(
    'receiptId,intentId,assetId,networkId,contractOrMint,recipient,amountDecimal,amountAtomic,status,confirmations,txHash,issuedAtIso,campaignId,note',
    receipts.filter((r) => !isSampleReceipt(r)),
    (r, dec, atom) => [
      r.receiptId, r.intentId, r.assetId, r.networkId, r.contractOrMint ?? '', r.recipient,
      dec, atom, r.status, r.confirmations, r.txHash, r.issuedAtIso, r.campaignId ?? '', r.note ?? '',
    ]
  );
}

export function exportTaxLedgerCsv(receipts: readonly ReceiptRecord[]): string {
  return (
    '# Informational coin-level ledger exported by GhosTip (no fiat FX valuation implied; consult a qualified tax advisor)\n' +
    buildCsvLines(
      'dateUtc,type,asset,network,quantity,atomicUnits,txHash,recipient,notes',
      receipts.filter((r) => r.status === 'finalized' && !isSampleReceipt(r)),
      (r, dec, atom) => [r.issuedAtIso, 'CREATOR_DONATION_IN', r.assetId, r.networkId, dec, atom, r.txHash, r.recipient, r.note ?? '']
    )
  );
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
  campaigns?: Record<string, unknown>[];
  memberships?: Record<string, unknown>[];
  pendingIntents?: Record<string, unknown>[];
  profileMeta?: Record<string, unknown> | null;
  encryptedSigningKeys?: Record<string, unknown>[];
  skipped: {
    receipts: number;
    replayClaims: number;
    profileTargets: number;
  };
  warnings: string[];
}

export interface MigratedVaultPayload {
  schema: 'ghostip.dashboard.v2';
  sourceSchema: 'ghostip.dashboard.v1' | 'ghostip.dashboard.v2';
  migrated: boolean;
  receipts: ReceiptRecord[];
  replayClaims: Array<[string, string]>;
  profileTargets: VaultProfileTarget[];
  signedProfile: unknown | null;
  legacyRequireTagKeys: string[];
  campaigns: Record<string, unknown>[];
  memberships: Record<string, unknown>[];
  pendingIntents: Record<string, unknown>[];
  profileMeta: Record<string, unknown> | null;
  encryptedSigningKeys: Record<string, unknown>[];
  skipped: {
    receipts: number;
    replayClaims: number;
    profileTargets: number;
  };
  warnings: string[];
}

export interface BackupVerificationResult {
  valid: boolean;
  schema: string;
  payloadSchema?: 'ghostip.dashboard.v1' | 'ghostip.dashboard.v2';
  receiptCount: number;
  targetCount: number;
  hasSignedProfile: boolean;
  warnings?: string[];
  error?: string;
}

export interface VaultMergeResult {
  merged: MigratedVaultPayload;
  addedReceiptsFromLocal: number;
  addedReceiptsFromRemote: number;
  mergedTargets: VaultProfileTarget[];
}

const VAULT_BAD_KEYS = /*#__PURE__*/ new Set(['__proto__', 'constructor', 'prototype']);
const RECEIPT_STATUSES = /*#__PURE__*/ new Set<VerificationStatus>(['unverified', 'observed', 'confirmed', 'finalized', 'reorged', 'failed']);
const POS_INT_RE = /^[1-9]\d{0,77}$/;
const NONNEG_INT_RE = /^(?:0|[1-9]\d{0,77})$/;
const CTRL_RE = /[\u0000-\u001f\u007f]/;

function assertSafeVaultTree(val: unknown, depth = 0): void {
  if (depth > 32) fail('Vault payload exceeds max depth.');
  if (!val || typeof val !== 'object') return;
  if (isA(val)) {
    for (const item of val) assertSafeVaultTree(item, depth + 1);
    return;
  }
  const proto = Object.getPrototypeOf(val);
  if (proto !== Object.prototype && proto !== null) fail('Vault payload requires plain objects.');
  for (const k of Object.getOwnPropertyNames(val)) {
    if (VAULT_BAD_KEYS.has(k)) fail(`Prohibited prototype-pollution key "${k}" in vault payload.`);
    assertSafeVaultTree((val as Record<string, unknown>)[k], depth + 1);
  }
}

function checkReceipt(raw: unknown): ReceiptRecord | null {
  if (!isRec(raw)) return null;
  const {
    schema, receiptId, intentId, assetId, networkId, recipient, contractOrMint: cm,
    expectedAmountAtomic: exp, verifiedAmountAtomic: ver, txHash, confirmations: conf, status,
    issuedAtIso: iso, maintainerAuthorized: mAuth, maintainerAmountAtomic: mAmt,
    note, campaignId, membershipTierId,
  } = raw;
  if (schema !== REC_SCHEMA || !isStr(receiptId, 128) || !isStr(intentId, 128) || !isStr(assetId, 16) || !isStr(networkId, 80)) return null;
  const pair = getSupportedPair(assetId, networkId);
  if (!pair || !isStr(recipient, 140) || !validateAddressForPair(pair.assetId, pair.networkId, { address: recipient }).valid) return null;
  const { assetId: pa, networkId: pn, contractOrMint: pc } = pair;
  let contractOrMint: string | undefined;
  if (pc) {
    if (cm !== undefined) {
      if (!isS(cm) || cm.toLowerCase() !== pc.toLowerCase()) return null;
      contractOrMint = pc;
    }
  } else if (cm !== undefined && cm !== '') return null;
  if (
    !isNumStr(exp, POS_INT_RE) || !isNumStr(ver, POS_INT_RE) || !isStr(txHash, 128, 16) ||
    typeof conf !== 'number' || !Number.isSafeInteger(conf) || conf < 0 ||
    !isS(status) || !RECEIPT_STATUSES.has(status as VerificationStatus) ||
    !isS(iso) || Number.isNaN(Date.parse(iso)) ||
    typeof mAuth !== 'boolean' || !isNumStr(mAmt, NONNEG_INT_RE) ||
    !optStr(note, 500) || !optStr(campaignId, 128) || !optStr(membershipTierId, 128)
  ) return null;
  return {
    schema: REC_SCHEMA,
    receiptId: receiptId.trim(),
    intentId: intentId.trim(),
    assetId: pa,
    networkId: pn,
    recipient: recipient.trim(),
    expectedAmountAtomic: exp,
    verifiedAmountAtomic: ver,
    txHash: txHash.trim(),
    confirmations: conf,
    status: status as VerificationStatus,
    issuedAtIso: iso,
    maintainerAuthorized: mAuth,
    maintainerAmountAtomic: mAmt,
    ...(contractOrMint !== undefined ? { contractOrMint } : {}),
    ...(note !== undefined ? { note } : {}),
    ...(campaignId !== undefined ? { campaignId } : {}),
    ...(membershipTierId !== undefined ? { membershipTierId } : {}),
  };
}

function checkTarget(raw: unknown, legacySet: ReadonlySet<string>): VaultProfileTarget | null {
  if (!isRec(raw)) return null;
  const { assetId, networkId, address, destinationTag: rt, requireDestinationTag: rr, memo: rm } = raw;
  if (!isStr(assetId, 16) || !isStr(networkId, 80) || !isStr(address, 140)) return null;
  const pair = getSupportedPair(assetId, networkId);
  if (!pair) return null;
  const { assetId: pa, networkId: pn } = pair;
  let tag: string | undefined;
  if (rt != null) {
    if (typeof rt === 'number') {
      if (!Number.isInteger(rt) || rt < 0 || rt > 4294967295) return null;
      tag = '' + rt;
    } else if (isS(rt)) {
      if (rt.trim().length > 16) return null;
      tag = rt.trim() || undefined;
    } else return null;
  }
  let reqTag = false;
  if (rr != null) {
    if (typeof rr !== 'boolean') return null;
    reqTag = rr;
  }
  let memo: string | undefined;
  if (rm != null) {
    if (checkMemoField(rm) !== undefined) return null;
    memo = cleanUriText(rm as string, 120, 'memo') || undefined;
  }
  const val = (a: string, req: boolean) =>
    validateAddressForPair(pa, pn, { address: a, destinationTag: tag, memo, ...(req ? { requireDestinationTag: true } : {}) });
  const check = val(address, reqTag);
  const norm = check.normalizedAddress;
  if (!check.valid || !norm) return null;
  if (pa === 'XRP' && !reqTag && (legacySet.has(`XRP|${pn}|${norm}`) || legacySet.has(`XRP|${pn}|${address.trim()}`)) && val(norm, true).valid) {
    reqTag = true;
  }
  return {
    assetId: pa,
    networkId: pn,
    address: norm,
    ...(tag !== undefined ? { destinationTag: tag } : {}),
    ...(reqTag ? { requireDestinationTag: true } : {}),
    ...(memo !== undefined ? { memo } : {}),
  };
}

function filterVaultArray<T>(raw: unknown, check: (item: unknown) => T | null): [T[], number] {
  const out: T[] = [];
  let skipped = 0;
  if (isA(raw)) {
    for (const item of raw) {
      const ok = check(item);
      if (ok !== null) out.push(ok);
      else skipped++;
    }
  } else if (raw !== undefined) skipped++;
  return [out, skipped];
}

const VAULT_SECRET_KEY_RE = /^(?:(?:private|secret)Key(?:Hex)?|mnemonic|seed(?:Phrase)?)$/;
type V2ListField = 'campaigns' | 'memberships' | 'pendingIntents' | 'encryptedSigningKeys';
const V2_LISTS: ReadonlyArray<readonly [V2ListField, string, readonly string[], boolean?]> = [
  ['campaigns', 'campaign record', ['id', 'campaignId']],
  ['memberships', 'membership record', ['id', 'tierId']],
  ['pendingIntents', 'pending intent', ['intentId', 'id']],
  ['encryptedSigningKeys', 'signing key entry', ['keyId', 'id', 'publicKeyHex'], true],
];

/**
 * Validates a decrypted dashboard vault snapshot before restoring UI state (SECURITY_AUDIT_REPORT §6.3).
 * Accepts ghostip.dashboard.v1 and ghostip.dashboard.v2. Throws on non-object roots, unsupported schemas,
 * or prototype-pollution keys; filters invalid entries while reporting non-fatal warnings for skipped items.
 */
export function validateVaultPayload(raw: unknown): ValidatedVaultPayload {
  if (!isRec(raw)) fail('Vault payload must be a plain object.');
  assertSafeVaultTree(raw);
  if (raw.schema !== undefined && raw.schema !== V1_SCHEMA && raw.schema !== V2_SCHEMA) fail('Unsupported vault payload schema.');
  const warnings: string[] = [];
  const noteSkip = (n: number, label: string) => {
    if (n > 0) warnings.push(`Skipped ${n} ${label}(s).`);
  };
  const optRec = (v: unknown, label: string, clone: boolean): Record<string, unknown> | null => {
    if (v == null) return null;
    if (isRec(v)) return clone ? { ...v } : v;
    warnings.push(`Ignored malformed ${label} in vault.`);
    return null;
  };
  const [receipts, sr] = filterVaultArray(raw.receipts, checkReceipt);
  const [replayClaims, sc] = filterVaultArray<[string, string]>(raw.replayClaims, (e) =>
    isA(e) && e.length === 2 && isStr(e[0], 256) && isStr(e[1], 128) && !CTRL_RE.test(e[0]) && !CTRL_RE.test(e[1])
      ? [e[0].trim(), e[1].trim()]
      : null
  );
  const legacyRequireTagKeys = isA(raw.requireTagKeys) ? raw.requireTagKeys.filter((k): k is string => isStr(k, 299)) : [];
  const legacySet = new Set(legacyRequireTagKeys);
  const [profileTargets, st] = filterVaultArray(raw.profileTargets, (item) => checkTarget(item, legacySet));
  const signedProfile = optRec(raw.signedProfile, 'signed profile entry', false);
  noteSkip(sr, 'corrupt receipt');
  noteSkip(sc, 'corrupt replay claim');
  noteSkip(st, 'invalid profile target');

  const out: ValidatedVaultPayload = {
    receipts,
    replayClaims,
    profileTargets,
    signedProfile,
    legacyRequireTagKeys,
    skipped: { receipts: sr, replayClaims: sc, profileTargets: st },
    warnings,
  };

  if (raw.schema === V2_SCHEMA || raw.profileMeta !== undefined || V2_LISTS.some(([k]) => raw[k] !== undefined)) {
    for (const [field, label, , isKey] of V2_LISTS) {
      const [items, skip] = filterVaultArray(raw[field], (v) =>
        !isRec(v) || (isKey && (Object.keys(v).some((k) => VAULT_SECRET_KEY_RE.test(k)) || !isStr(v.ciphertextB64, 65536) || !isStr(v.saltB64, 256) || !isStr(v.ivB64, 256)))
          ? null
          : { ...v }
      );
      noteSkip(skip, `invalid ${label}`);
      out[field] = items;
    }
    out.profileMeta = optRec(raw.profileMeta, 'profileMeta entry', true);
  }

  return out;
}

/**
 * Normalizes and migrates a validated ghostip.dashboard.v1 or ghostip.dashboard.v2 payload into the canonical
 * ghostip.dashboard.v2 structure without mutating the input.
 */
export function migrateVaultPayload(raw: unknown): MigratedVaultPayload {
  const v = validateVaultPayload(raw);
  const sourceSchema: typeof V1_SCHEMA | typeof V2_SCHEMA = isRec(raw) && raw.schema === V2_SCHEMA ? V2_SCHEMA : V1_SCHEMA;
  const defs: Record<string, unknown> = { profileMeta: null };
  for (const [k] of V2_LISTS) defs[k] = [];
  return {
    ...(defs as Pick<MigratedVaultPayload, V2ListField | 'profileMeta'>),
    ...v,
    schema: V2_SCHEMA,
    sourceSchema,
    migrated: sourceSchema !== V2_SCHEMA,
  };
}

/**
 * Non-destructive dry-run verification of any encrypted GhosTip backup (ghostip.encrypted-dashboard.v1,
 * ghostip.vault-record.v1, or ghostip.encrypted-receipts.v1). Never throws and never mutates state.
 */
export async function verifyEncryptedBackup(blob: unknown, passphrase: string): Promise<BackupVerificationResult> {
  const fallbackSchema = isRec(blob) && isS(blob.schema) ? blob.schema : isS(blob) ? 'json-string' : 'unknown';
  try {
    const dec = await decryptAnyEncryptedBackup(blob, passphrase);
    const mig = migrateVaultPayload(dec.payload);
    return {
      valid: true,
      schema: dec.sourceSchema,
      payloadSchema: mig.sourceSchema,
      receiptCount: mig.receipts.length,
      targetCount: mig.profileTargets.length,
      hasSignedProfile: mig.signedProfile !== null,
      ...(mig.warnings.length > 0 ? { warnings: mig.warnings } : {}),
    };
  } catch (err) {
    return {
      valid: false,
      schema: fallbackSchema,
      receiptCount: 0,
      targetCount: 0,
      hasSignedProfile: false,
      error: err instanceof Error ? err.message : 'Encrypted backup verification failed.',
    };
  }
}

const MERGE_STATUS_RANK: Readonly<Record<VerificationStatus, number>> = Object.freeze({
  unverified: 0,
  failed: 0,
  observed: 1,
  confirmed: 2,
  finalized: 3,
  reorged: 4,
});

function pickPreferredReceipt(a: ReceiptRecord, b: ReceiptRecord): ReceiptRecord {
  const sa = isSampleReceipt(a);
  if (sa !== isSampleReceipt(b)) return { ...(sa ? b : a) };
  const ra = MERGE_STATUS_RANK[a.status] ?? 0;
  const rb = MERGE_STATUS_RANK[b.status] ?? 0;
  const bWins =
    rb !== ra ? rb > ra : b.confirmations !== a.confirmations ? b.confirmations > a.confirmations : isNewer(Date.parse(a.issuedAtIso), Date.parse(b.issuedAtIso));
  const [w, l] = bWins ? [b, a] : [a, b];
  const m: ReceiptRecord = { ...w };
  if (!m.note && l.note && !isSampleReceipt(l)) m.note = l.note;
  if (!m.campaignId && l.campaignId) m.campaignId = l.campaignId;
  if (!m.membershipTierId && l.membershipTierId) m.membershipTierId = l.membershipTierId;
  return m;
}

function indexReceipts(list: readonly ReceiptRecord[]): Map<string, ReceiptRecord> {
  const m = new Map<string, ReceiptRecord>();
  for (const r of list) {
    const k = canonicalTxKey(r.networkId, r.txHash);
    const prev = m.get(k);
    m.set(k, prev ? pickPreferredReceipt(prev, r) : { ...r });
  }
  return m;
}

function mergeRecordCollection(
  localItems: readonly Record<string, unknown>[],
  remoteItems: readonly Record<string, unknown>[],
  idFields: readonly string[]
): Record<string, unknown>[] {
  const keyOf = (item: Record<string, unknown>): string => {
    for (const f of idFields) {
      if (isS(item[f]) && item[f].trim()) return `${f}:${item[f].trim()}`;
    }
    return JSON.stringify(item);
  };
  const m = new Map<string, Record<string, unknown>>();
  for (const item of localItems) m.set(keyOf(item), { ...item });
  for (const item of remoteItems) {
    const k = keyOf(item);
    if (!m.has(k)) m.set(k, { ...item });
  }
  return mapVals(m);
}

const signedProfileTimestamp = (sp: unknown): number =>
  isRec(sp) && isRec(sp.profile) && isS(sp.profile.updatedAtIso) ? Date.parse(sp.profile.updatedAtIso) : NaN;

/**
 * Non-destructive conflict merge between two vault snapshots (e.g. after VaultConflictError across tabs).
 * Deduplicates receipts by canonicalTxKey (upgrading observed -> confirmed -> finalized, preserving reorged
 * transitions and non-sample receipts), merges creator targets without dropping edits, preserves signed profiles
 * and replay claims monotonically, and never mutates inputs.
 */
export function mergeVaultPayloads(local: unknown, remote: unknown): VaultMergeResult {
  const loc = migrateVaultPayload(local);
  const rem = migrateVaultPayload(remote);
  const lm = indexReceipts(loc.receipts);
  const rm = indexReceipts(rem.receipts);
  let addedReceiptsFromLocal = 0;
  let addedReceiptsFromRemote = 0;
  const recMap = new Map<string, ReceiptRecord>();
  for (const [k, r] of lm) {
    const other = rm.get(k);
    if (other) recMap.set(k, pickPreferredReceipt(r, other));
    else {
      addedReceiptsFromLocal++;
      recMap.set(k, { ...r });
    }
  }
  for (const [k, r] of rm) {
    if (!lm.has(k)) {
      addedReceiptsFromRemote++;
      recMap.set(k, { ...r });
    }
  }

  const tKey = (x: VaultProfileTarget) => `${x.assetId}@${x.networkId}@${x.address}@${x.destinationTag ?? ''}`;
  const tMap = new Map<string, VaultProfileTarget>();
  for (const x of loc.profileTargets) tMap.set(tKey(x), { ...x });
  for (const x of rem.profileTargets) {
    const k = tKey(x);
    const p = tMap.get(k);
    tMap.set(
      k,
      p
        ? { ...p, ...(x.requireDestinationTag === true ? { requireDestinationTag: true } : {}), ...(!p.memo && x.memo ? { memo: x.memo } : {}) }
        : { ...x }
    );
  }
  const mergedTargets = mapVals(tMap);

  const cMap = new Map<string, string>();
  for (const [k, v] of [...loc.replayClaims, ...rem.replayClaims]) if (!cMap.has(k)) cMap.set(k, v);

  const ls = loc.signedProfile;
  const rs = rem.signedProfile;
  const signedProfile = ls && rs ? (isNewer(signedProfileTimestamp(ls), signedProfileTimestamp(rs)) ? rs : ls) : (ls ?? rs);
  const lsk = loc.skipped;
  const rsk = rem.skipped;

  const merged = {
    schema: V2_SCHEMA,
    sourceSchema: V2_SCHEMA,
    migrated: false,
    receipts: mapVals(recMap),
    replayClaims: [...cMap.entries()],
    profileTargets: mergedTargets,
    signedProfile,
    legacyRequireTagKeys: [...new Set([...loc.legacyRequireTagKeys, ...rem.legacyRequireTagKeys])],
    profileMeta: loc.profileMeta || rem.profileMeta ? { ...(rem.profileMeta ?? {}), ...(loc.profileMeta ?? {}) } : null,
    skipped: {
      receipts: lsk.receipts + rsk.receipts,
      replayClaims: lsk.replayClaims + rsk.replayClaims,
      profileTargets: lsk.profileTargets + rsk.profileTargets,
    },
    warnings: [...loc.warnings, ...rem.warnings],
  } as MigratedVaultPayload;

  for (const [k, , ids] of V2_LISTS) merged[k] = mergeRecordCollection(loc[k], rem[k], ids);

  return { merged, addedReceiptsFromLocal, addedReceiptsFromRemote, mergedTargets };
}
