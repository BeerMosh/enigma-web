export const LICENSE_STORAGE_KEY = 'enigma.productLicense.v1';
export const LICENSE_ISSUER = 'JVA';
export const LICENSE_CERT_THUMBPRINT = '224F11FDB001E1408783BD4CF3EF20A1C5BF2FF1';
export const LICENSE_PUBLIC_KEY_SPKI_BASE64 = 'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAnXmbPWAQAou3k1gEl2sA9EtVKtiaTYAI07qqnTb63bwzjWVIVz2kOnmiEnC7HA25vLwx2XS54qsdglPpVPJjzkppHr8aTk/UdtBQXZdFDHTw3piu8/rf98WcLvZ0kT9i1lPYa6khi+Wx3IASeOmxHN7XNblIQuBrQD58gE5eNDSqSCg8RP/kWWEsBZm1VAac6Cv4krz08b06B9yStt3g543nkQ+htMJfwy1+a9VsbsK+iJCrbatmG8CI45WWGnJrivbB3Zcn611cmf+QKsJ5CY6AfqSRAruuEv54xZliMWvQ+P91zDvbBhYwM7G0UXuBjSyB7FAyRCEzcA8ZtDw7BhCAyX1xRdegiEQUQ31y3KJSVZb6Oj/irDNZ6Htlt0GI2ncSNjP9y5tB47/V27Hu1S6Fi91m8YhaeEfZiu55WB6g05o3md9QQmhxK3Jt7vF1OrCjKa2Oy7yhT6yWowiIg1z4Dao8jsGXJ5y+MKWXh04xNuZ0w64pW1DvH9861sk5AgMBAAE=';

// v1: licencia técnica sin titular. v2: añade titular y tipo (anual o permanente) dentro de la firma.
const SIGNED_FIELDS = {
  1: ['schemaVersion', 'product', 'issuer', 'issuerThumbprint', 'serial', 'issuedAt', 'expiresAt'],
  2: ['schemaVersion', 'product', 'issuer', 'issuerThumbprint', 'serial', 'licensee', 'licenseType', 'issuedAt', 'expiresAt']
};
export const LICENSEE_PATTERN = /^[\p{L}\p{N} .,_()-]{1,80}$/u;
export const LICENSE_TYPES = ['annual', 'perpetual'];

export function canonicalLicensePayload(payload) {
  const fields = SIGNED_FIELDS[payload?.schemaVersion] || SIGNED_FIELDS[1];
  return JSON.stringify(Object.fromEntries(fields.map(field => [field, payload[field]])));
}

function decodeBase64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

export async function verifyProductLicense(envelope, {
  publicKeySpkiBase64 = LICENSE_PUBLIC_KEY_SPKI_BASE64,
  expectedThumbprint = LICENSE_CERT_THUMBPRINT,
  now = Date.now()
} = {}) {
  const invalid = reason => ({ status: 'invalid', reason });
  const payload = envelope?.payload;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || typeof envelope.signature !== 'string') return invalid('Formato de licencia no válido.');
  if (![1, 2].includes(payload.schemaVersion) || payload.product !== 'Enigma' || payload.issuer !== LICENSE_ISSUER
    || payload.issuerThumbprint !== expectedThumbprint
    || !/^JVA-EN-[A-F0-9]{32}$/.test(payload.serial || '')
    || typeof payload.issuedAt !== 'string'
    || !(payload.expiresAt === null || typeof payload.expiresAt === 'string')) return invalid('Los datos de licencia no coinciden con JVA Enigma.');
  if (payload.schemaVersion === 2) {
    if (typeof payload.licensee !== 'string' || !LICENSEE_PATTERN.test(payload.licensee) || payload.licensee.trim() !== payload.licensee) return invalid('El titular de la licencia no es válido.');
    if (!LICENSE_TYPES.includes(payload.licenseType)) return invalid('El tipo de licencia no es válido.');
    if ((payload.licenseType === 'perpetual') !== (payload.expiresAt === null)) return invalid('El tipo de licencia no coincide con su vencimiento.');
  }
  const issuedAt = Date.parse(payload.issuedAt);
  const expiresAt = payload.expiresAt === null ? null : Date.parse(payload.expiresAt);
  if (!Number.isFinite(issuedAt) || (payload.expiresAt !== null && !Number.isFinite(expiresAt))) return invalid('Las fechas de la licencia no son válidas.');
  try {
    const key = await crypto.subtle.importKey('spki', decodeBase64(publicKeySpkiBase64), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeBase64(envelope.signature), new TextEncoder().encode(canonicalLicensePayload(payload)));
    if (!valid) return invalid('La firma de la licencia no es válida.');
  } catch {
    return invalid('No se pudo verificar la firma de la licencia.');
  }
  if (issuedAt > now + 5 * 60_000) return invalid('La fecha de emisión está en el futuro.');
  return {
    status: expiresAt !== null && expiresAt <= now ? 'expired' : 'valid',
    serial: payload.serial,
    issuer: payload.issuer,
    licensee: payload.schemaVersion === 2 ? payload.licensee : null,
    licenseType: payload.schemaVersion === 2 ? payload.licenseType : (payload.expiresAt === null ? 'perpetual' : 'annual'),
    expiresAt: payload.expiresAt
  };
}
