// Security keys and passkeys (WebAuthn) as a second factor. The browser
// talks to the key; the server checks the answers.
import * as pz from "./crypto.js";
import { api } from "./common.js";

// (a browser never uses keys for an IP address, only for a name)
export const namedHost = () => !/^[\d.]+$|^\[/.test(location.hostname);
export function keysSupported() {
  return namedHost() && !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials);
}

const b = (buf) => pz.b64u(new Uint8Array(buf));

// proof is what the server wants before a new second factor is added: the
// auth key of the master password and an existing factor (factors.js).
export async function registerKey(name, proof) {
  const o = await api("POST", "/api/account/keys/start", proof);
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: pz.unb64u(o.challenge),
    rp: { id: o.rp_id, name: o.rp_name },
    user: { id: pz.unb64u(o.user_id), name: o.user_name, displayName: o.user_name },
    pubKeyCredParams: o.algs.map((alg) => ({ type: "public-key", alg })),
    excludeCredentials: o.exclude.map((c) => ({ type: c.type, id: pz.unb64u(c.id) })),
    authenticatorSelection: { userVerification: "preferred", residentKey: "discouraged" },
    attestation: "none",
    timeout: 120000,
  } });
  await api("POST", "/api/account/keys", { name, current_auth: proof.current_auth, registration: {
    id: b(cred.rawId), client_data: b(cred.response.clientDataJSON), attestation: b(cred.response.attestationObject),
  } });
}

// askKey lets one of the security keys answer the challenge from path.
export async function askKey(path) {
  const o = await api("POST", path);
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: pz.unb64u(o.challenge),
    rpId: o.rp_id,
    allowCredentials: o.allow.map((c) => ({ type: c.type, id: pz.unb64u(c.id) })),
    userVerification: "preferred",
    timeout: 120000,
  } });
  return {
    id: b(cred.rawId), client_data: b(cred.response.clientDataJSON),
    authenticator_data: b(cred.response.authenticatorData), signature: b(cred.response.signature),
  };
}

export async function signInWithKey() {
  return api("POST", "/api/login/key", await askKey("/api/login/key/start"));
}
