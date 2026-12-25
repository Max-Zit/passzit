// Secret links (Send). The content is sealed here with a key that lives
// only in the link's #fragment; browsers never send the fragment to a
// server. An optional password adds a second key: the server only checks
// a value derived from it (to count wrong guesses), the content key needs
// the password itself.
import * as pz from "./crypto.js";

const aad = (id) => "passzit/send/v1|" + id;

// link: a value of the link's key alone. The server compares it before an
// opening counts, so a link cut on its way does not use the secret up.
async function keysFor(id, linkKey, password) {
  const link = pz.b64u(await pz.derive(linkKey, "passzit/send-link/v1"));
  if (!password) return { content: await pz.derive(linkKey, "passzit/send-key/v1"), auth: "", link };
  const pw = await pz.masterKey(password, pz.utf8("passzit/send/v1|" + id), { alg: "pbkdf2-sha256", t: 600000 });
  const both = new Uint8Array(linkKey.length + pw.length);
  both.set(linkKey);
  both.set(pw, linkKey.length);
  return { content: await pz.derive(both, "passzit/send-key/v1"), auth: pz.b64u(await pz.derive(pw, "passzit/send-auth/v1")), link };
}

// sealSend makes a link: { id, data (base64url), auth, link, fragment }.
export async function sealSend(payload, password) {
  const id = pz.b64u(pz.random(16));
  const linkKey = pz.random(32);
  const k = await keysFor(id, linkKey, password);
  const data = await pz.sealBytes(k.content, pz.utf8(JSON.stringify(payload)), aad(id));
  return { id, data: pz.b64u(data), auth: k.auth, link: k.link, fragment: pz.b64u(linkKey) };
}

// proofFor is what the server checks before it gives the data: { link } and,
// for a password-protected link, { auth }.
export async function proofFor(id, fragment, password) {
  const k = await keysFor(id, pz.unb64u(fragment), password);
  return k.auth ? { link: k.link, auth: k.auth } : { link: k.link };
}

// openSend opens what the server returned.
export async function openSend(id, fragment, password, dataB64) {
  const k = await keysFor(id, pz.unb64u(fragment), password);
  const plain = await pz.openBytes(k.content, pz.unb64u(dataB64), aad(id));
  return JSON.parse(pz.fromUtf8(plain));
}
