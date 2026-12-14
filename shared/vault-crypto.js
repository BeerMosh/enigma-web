export const KDF_ITERATIONS = 600000;
const encoder = new TextEncoder();

const toB64 = bytes => {
  const view = new Uint8Array(bytes);
  const chunks = [];
  for (let offset = 0; offset < view.length; offset += 0x8000) {
    chunks.push(String.fromCharCode(...view.subarray(offset, offset + 0x8000)));
  }
  return btoa(chunks.join(''));
};
const fromB64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

export async function deriveKey(password, salt, iterations = KDF_ITERATIONS) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function seal(data, key, salt, iterations = KDF_ITERATIONS) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(data)));
  return JSON.stringify({ app: 'Enigma', version: 1, kdf: 'PBKDF2-SHA256', iterations, cipher: 'AES-256-GCM', salt: toB64(salt), iv: toB64(iv), data: toB64(encrypted) }, null, 2);
}

function parseSealed(text) {
  const file = JSON.parse(text);
  if (file.app !== 'Enigma' || file.version !== 1 || file.kdf !== 'PBKDF2-SHA256' || file.cipher !== 'AES-256-GCM') throw new Error('El archivo no es una bóveda Enigma compatible.');
  const iterations = Number(file.iterations);
  if (!Number.isSafeInteger(iterations) || iterations < 100000 || iterations > 2000000) throw new Error('La configuración de cifrado del archivo no es válida.');
  return { file, iterations, salt: fromB64(file.salt) };
}

// Datos de cifrado de un archivo sellado sin descifrarlo (para saber si comparte sal e iteraciones con la bóveda local).
export function sealedParameters(text) {
  const { iterations, salt } = parseSealed(text);
  return { iterations, salt };
}

export async function openSealed(text, password) {
  const { iterations, salt } = parseSealed(text);
  const key = await deriveKey(password, salt, iterations);
  return openSealedWithKey(text, key);
}

// Abre un archivo sellado con una clave ya derivada; solo sirve si el archivo usa la misma sal e iteraciones.
export async function openSealedWithKey(text, key) {
  const { file, iterations, salt } = parseSealed(text);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.iv) }, key, fromB64(file.data));
  const data = JSON.parse(new TextDecoder().decode(plain));
  if (!data || !Array.isArray(data.entries) || data.entries.some(entry => !entry || typeof entry !== 'object' || Array.isArray(entry)))
    throw new Error('La bóveda no contiene una lista de accesos válida. No se han cambiado los datos.');
  data.entries = data.entries.map(entry => {
    const normalized = { ...entry };
    for (const field of ['id','name','type','environment','url','username','password','licenseExpires','licenseSeats','licenseStatus','notes','updatedAt']) {
      if (entry[field] !== undefined && entry[field] !== null && typeof entry[field] !== 'string')
        throw new Error('Un acceso de la bóveda tiene un formato no válido. No se han cambiado los datos.');
    }
    if (entry.type && !['login','license'].includes(entry.type)) throw new Error('Un elemento de la bóveda tiene un tipo no compatible. No se han cambiado los datos.');
    normalized.id ||= crypto.randomUUID();
    normalized.name ||= 'Acceso importado';
    normalized.type ||= 'login';
    for (const field of ['environment','url','username','password','licenseExpires','licenseSeats','licenseStatus','notes']) normalized[field] ||= '';
    normalized.licenseStatus ||= 'unspecified';
    normalized.updatedAt ||= new Date().toISOString();
    return normalized;
  });
  if (data.deleted !== undefined && (!data.deleted || typeof data.deleted !== 'object' || Array.isArray(data.deleted))) data.deleted = {};
  return { data, key, salt, iterations };
}
