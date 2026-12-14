// Configuración pública del cliente web. No contiene secretos: el identificador de aplicación de
// Microsoft Entra es público por diseño (flujo PKCE para aplicaciones de una sola página).
export const ENIGMA_WEB_CONFIG = {
  // TODO(javier): pegar aquí el "Id. de aplicación (cliente)" tras registrar Enigma en Microsoft Entra
  // (ver docs/ManualAdministrador.md, sección «Enigma en móvil y tableta»).
  microsoftClientId: '',
  // Cuentas Microsoft personales (OneDrive personal). Para cuentas de empresa usar 'organizations'.
  microsoftAuthority: 'https://login.microsoftonline.com/consumers',
  microsoftScopes: 'Files.ReadWrite offline_access',
  autoLockMinutes: 2,
  clipboardClearSeconds: 30
};
