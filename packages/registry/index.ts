export * from './types.ts';
export * from './networks.ts';
export * from './address-check.ts';

import { validateAddressForPair } from './address-check.ts';
import { getSupportedPair } from './networks.ts';
import type { MaintainerConfig, MaintainerValidationResult } from './types.ts';

export function validateMaintainerConfig(config: MaintainerConfig): MaintainerValidationResult {
  const errors: string[] = [];
  const verifiedKeys: string[] = [];

  if (!config || config.schema !== 'ghostip.maintainer.v1') {
    return { valid: false, errors: ['Maintainer config must have schema "ghostip.maintainer.v1".'], verifiedKeys };
  }
  if (!config.recipients || typeof config.recipients !== 'object') {
    return { valid: false, errors: ['Maintainer config missing recipients map.'], verifiedKeys };
  }

  const entries = Object.entries(config.recipients);
  if (config.enabled && entries.length === 0) {
    errors.push('Maintainer config cannot be enabled with zero configured recipient addresses.');
  }
  if (config.enabled && (!config.ownerVerifiedAt || Number.isNaN(Date.parse(config.ownerVerifiedAt)))) {
    errors.push('Enabled maintainer config requires a valid ISO-8601 ownerVerifiedAt timestamp.');
  }

  for (const [key, entry] of entries) {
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
