export * from './types.ts';
export * from './networks.ts';
export * from './address-check.ts';
export * from './text-safety.ts';

import { validateAddressForPair } from './address-check.ts';
import { getSupportedPair } from './networks.ts';
import type { MaintainerConfig, MaintainerValidationResult } from './types.ts';

export function validateMaintainerConfig(config: MaintainerConfig): MaintainerValidationResult {
  const errors: string[] = [];
  const verifiedKeys: string[] = [];

  if (!config || config.schema !== 'ghostip.maintainer.v1') {
    return { valid: false, errors: ['Maintainer config must have schema "ghostip.maintainer.v1".'], verifiedKeys };
  }
  if (typeof config.enabled !== 'boolean') {
    return { valid: false, errors: ['Maintainer config enabled flag must be a boolean.'], verifiedKeys };
  }
  if (!config.recipients || typeof config.recipients !== 'object' || Array.isArray(config.recipients)) {
    return { valid: false, errors: ['Maintainer config recipients must be a plain key-value object.'], verifiedKeys };
  }
  const proto = Object.getPrototypeOf(config.recipients);
  if (proto !== Object.prototype && proto !== null) {
    return { valid: false, errors: ['Maintainer config recipients must not use a custom prototype.'], verifiedKeys };
  }
  const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  for (const ownKey of Object.getOwnPropertyNames(config.recipients)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(ownKey)) {
      return {
        valid: false,
        errors: [`Prohibited prototype-pollution key "${ownKey}" in maintainer recipients.`],
        verifiedKeys,
      };
    }
  }

  const entries = Object.entries(config.recipients);
  if (config.enabled && entries.length === 0) {
    errors.push('Maintainer config cannot be enabled with zero configured recipient addresses.');
  }
  if (config.enabled && (!config.ownerVerifiedAt || Number.isNaN(Date.parse(config.ownerVerifiedAt)))) {
    errors.push('Enabled maintainer config requires a valid ISO-8601 ownerVerifiedAt timestamp.');
  }

  for (const [key, entry] of entries) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      errors.push(`Prohibited prototype-pollution key "${key}" in maintainer recipients.`);
      continue;
    }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      errors.push(`Maintainer recipient "${key}" must be an object with an address.`);
      continue;
    }
    const at = key.indexOf('@');
    if (at <= 0) {
      errors.push(`Invalid maintainer recipient key "${key}" (expected ASSET@NETWORK_ID).`);
      continue;
    }
    const assetId = key.slice(0, at);
    const networkId = key.slice(at + 1);
    const pair = getSupportedPair(assetId, networkId);
    if (!pair) {
      errors.push(`Maintainer recipient key "${key}" is not an allowlisted asset/network pair.`);
      continue;
    }
    const res = validateAddressForPair(assetId, networkId, entry);
    if (!res.valid) {
      errors.push(`Maintainer recipient "${key}" failed validation: ${res.error}`);
      continue;
    }
    verifiedKeys.push(key);
  }

  return { valid: errors.length === 0, errors, verifiedKeys };
}
