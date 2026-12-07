/**
 * Minimal WebAuthn plumbing: convert between the JSON the server exchanges and
 * the ArrayBuffer-based structures the browser API expects.
 */

export function webauthnSupported() {
  // WebAuthn only works in a secure context; localhost counts as secure.
  return Boolean(
    typeof window !== "undefined" &&
      window.isSecureContext &&
      window.PublicKeyCredential &&
      navigator.credentials &&
      typeof navigator.credentials.get === "function" &&
      typeof navigator.credentials.create === "function"
  );
}

export function base64UrlToBuffer(value) {
  const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

export function bufferToBase64Url(buffer) {
  if (!buffer) return "";
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function creationOptions(options) {
  const publicKey = { ...options };
  publicKey.challenge = base64UrlToBuffer(options.challenge);
  publicKey.user = { ...options.user, id: base64UrlToBuffer(options.user.id) };
  publicKey.excludeCredentials = (options.excludeCredentials || []).map((item) => ({
    ...item,
    id: base64UrlToBuffer(item.id),
  }));
  return publicKey;
}

export function requestOptions(options) {
  const publicKey = { ...options };
  publicKey.challenge = base64UrlToBuffer(options.challenge);
  publicKey.allowCredentials = (options.allowCredentials || []).map((item) => ({
    ...item,
    id: base64UrlToBuffer(item.id),
  }));
  return publicKey;
}

export function registrationPayload(credential) {
  const response = credential.response || {};
  const transports =
    typeof response.getTransports === "function" ? response.getTransports() : [];
  return {
    id: bufferToBase64Url(credential.rawId),
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type || "public-key",
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults:
      typeof credential.getClientExtensionResults === "function"
        ? credential.getClientExtensionResults()
        : {},
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      attestationObject: bufferToBase64Url(response.attestationObject),
      transports,
    },
  };
}

export function authenticationPayload(credential) {
  const response = credential.response || {};
  return {
    id: bufferToBase64Url(credential.rawId),
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type || "public-key",
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults:
      typeof credential.getClientExtensionResults === "function"
        ? credential.getClientExtensionResults()
        : {},
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      authenticatorData: bufferToBase64Url(response.authenticatorData),
      signature: bufferToBase64Url(response.signature),
      userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : null,
    },
  };
}
