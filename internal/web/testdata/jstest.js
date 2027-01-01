// Browser side of TestJavaScriptCrypto: runs static/pz/crypto.js and
// generator.js against the Go reference values (case.json) and writes the
// results back to the test server.
import * as pz from "/static/pz/crypto.js";
import { password, passphrase, randomInt } from "/static/pz/generator.js";
import { WORDS } from "/static/pz/words.js";
import { siteOf, match } from "/ext/domain.js";
import * as tr from "/static/pz/transfer.js";
import * as totp from "/static/pz/totp.js";
import * as sshkey from "/static/pz/sshkey.js";
import * as sl from "/static/pz/sendlink.js";
import * as qr from "/static/pz/qr.js";

const out = {};
try {
  const c = await (await fetch("/case.json")).json();
  const salt = pz.unhex(c.salt);
  const mk = await pz.masterKey(c.password, salt, c.kdf);
  out.master = pz.hex(mk);
  out.auth = pz.hex(await pz.derive(mk, pz.INFO.auth));
  out.wrap = pz.hex(await pz.derive(mk, pz.INFO.wrap));
  out.pbkdf2 = pz.hex(await pz.masterKey(c.password, salt, { alg: "pbkdf2-sha256", t: 600000 }));
  out.sealed = await pz.seal(pz.unhex(c.key), pz.utf8(c.plain), c.aad, pz.unhex(c.nonce));
  // values made by Go open here
  out.goOpen = pz.fromUtf8(await pz.open(pz.unhex(c.key), c.goSealed, c.aad));
  out.goOpenSealed = pz.fromUtf8(await pz.openSealed(pz.unb64u(c.priv), pz.unb64u(c.pub), c.goSealedTo, "x"));
  try { await pz.open(pz.unhex(c.key), c.goSealed, "other"); out.wrongAAD = "opened"; } catch (e) { out.wrongAAD = e.name; }
  // values made here are opened by Go
  out.jsSealedTo = await pz.sealTo(pz.unb64u(c.pub), pz.utf8("from javascript"), "y");
  out.fileSealed = pz.b64u(await pz.sealBytes(pz.unhex(c.key), pz.utf8("file from javascript"), pz.AAD.file("f-1")));
  out.fileRoundTrip = pz.fromUtf8(await pz.openBytes(pz.unhex(c.key), pz.unb64u(out.fileSealed), pz.AAD.file("f-1"))) === "file from javascript";
  out.recovery = pz.formatRecoveryKey(pz.unhex(c.recoveryRaw));
  out.recoveryParsed = pz.hex(pz.parseRecoveryKey(c.recoveryText.toLowerCase().replace(/-/g, " ")));
  out.fingerprint = await pz.fingerprint(pz.unb64u(c.pub));
  // a whole account round trip in the browser
  const acc = await pz.newAccount("pässwörd-Test-123", { alg: "argon2id", m: 19456, t: 2, p: 1 });
  const keys = await pz.keysFromPassword("pässwörd-Test-123", pz.unb64u(acc.salt), acc.kdf);
  const opened = await pz.unlockAccount(keys.wrap, acc);
  out.accountRoundTrip = pz.hex(opened.accountKey) === pz.hex(acc.keys.accountKey) && pz.b64u(keys.auth) === acc.auth;
  out.account = { salt: acc.salt, auth: acc.auth, wrapped_account_key: acc.wrapped_account_key, account_key: pz.b64u(acc.keys.accountKey) };
  // the own public key comes from the private key (also one made by Go);
  // a different one from the server is refused
  out.ownPublicKey = pz.b64u(opened.publicKey) === acc.public_key && pz.b64u(await pz.publicKeyOf(pz.unb64u(c.priv))) === c.pub;
  try { await pz.unlockAccount(keys.wrap, Object.assign({}, acc, { public_key: c.pub })); out.otherPublicKey = "opened"; } catch (e) { out.otherPublicKey = "refused"; }
  // key derivation order: nothing moves an account to weaker settings unnoticed
  const a64 = { alg: "argon2id", m: 65536, t: 3, p: 4 }, a19 = { alg: "argon2id", m: 19456, t: 2, p: 1 }, pb = { alg: "pbkdf2-sha256", t: 600000 };
  const a19t11 = { alg: "argon2id", m: 19456, t: 11, p: 1 };
  // decrypted files: a page type never becomes a blob: page on this origin
  const { safeFileType, kdfWeaker } = await import("/static/pz/common.js");
  out.safeTypes = ["text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "", "image/png", "Application/PDF; x=1"].map(safeFileType).join(",") ===
    "application/octet-stream,application/octet-stream,application/octet-stream,application/octet-stream,application/octet-stream,image/png,application/pdf";
  out.kdfOrder =pz.kdfBelow(a19, a64) && !pz.kdfBelow(a64, a19) && !pz.kdfBelow(a64, a64) && pz.kdfBelow(pb, a19) && !pz.kdfBelow(a19, pb) &&
    pz.kdfBelow(pb, { alg: "pbkdf2-sha256", t: 900000 }) && !pz.kdfBelow({ alg: "argon2id", m: 1, t: 1, p: 1 }, a64) &&
    // more passes do not make up for less memory (nor the other way round),
    // and the web vault never re-wraps to such a policy by itself
    pz.kdfBelow(a19t11, a64) && pz.kdfBelow(a64, a19t11) && !kdfWeaker(a64, a19t11) && !kdfWeaker(a19t11, a64) &&
    kdfWeaker(a19, a64) && !kdfWeaker(a64, a19) && !kdfWeaker(a64, a64) && kdfWeaker(pb, a19) && !kdfWeaker(a19, pb) &&
    kdfWeaker(a64, { alg: "argon2id", m: 65536, t: 4, p: 1 }) && !kdfWeaker(a64, { alg: "argon2id", m: 131072, t: 2, p: 4 });
  // a salt from the server shorter than 16 bytes is refused
  try { await pz.keysFromPassword("x", new Uint8Array(15), a19); out.shortSalt = "derived"; } catch (e) { out.shortSalt = e.message; }
  // generator
  const pw = password({ length: 32, lower: true, upper: true, digits: true, symbols: true });
  out.genPassword = pw.length === 32 && /[a-z]/.test(pw) && /[A-Z]/.test(pw) && /[0-9]/.test(pw) && /[^A-Za-z0-9]/.test(pw) && !/[lIO01]/.test(pw);
  // every word comes from the list, and a phrase splits back into its
  // words (no list word has a hyphen, see words_test.go)
  const wordSet = new Set(WORDS);
  out.genPhrase = [...Array(200)].every(() => {
    const parts = passphrase({ words: 6, separator: ".", capitalize: true, number: false }).split(".");
    return parts.length === 6 && parts.every((w) => wordSet.has(w[0].toLowerCase() + w.slice(1)));
  }) && [...Array(200)].every(() => passphrase({ words: 6, separator: "-", capitalize: false, number: false }).split("-").length === 6);
  const counts = new Array(6).fill(0);
  for (let i = 0; i < 60000; i++) counts[randomInt(6)]++;
  out.uniform = counts.every((n) => Math.abs(n - 10000) < 600);
  // registrable domains (Public Suffix List) and login matching
  const sites = { "www.example.com": "example.com", "a.b.example.co.uk": "example.co.uk", "foo.github.io": "foo.github.io", "github.io": "github.io",
    "city.kawasaki.jp": "city.kawasaki.jp", "x.y.kawasaki.jp": "x.y.kawasaki.jp", "192.168.1.10": "192.168.1.10", "intranet": "intranet", "shop.example.com.": "example.com" };
  out.sites = Object.entries(sites).filter(([h, want]) => siteOf(h) !== want).map(([h, want]) => h + "=" + siteOf(h) + " want " + want);
  const cases = [["https://github.com/login", "https://github.com/session", "host"], ["github.com", "https://gist.github.com/", "site"],
    ["https://a.github.io", "https://b.github.io", ""], ["https://example.com", "http://example.com", ""], ["http://example.com", "https://example.com", "host"],
    ["https://example.co.uk", "https://evil.co.uk", ""], ["https://10.0.0.1:8443", "https://10.0.0.1:8443/x", "host"], ["https://10.0.0.1:8443", "https://10.0.0.1/", ""],
    ["https://bank.example", "https://bank.example.evil.com", ""], ["javascript:alert(1)", "https://x.com", ""]];
  out.matches = cases.filter(([a, b, want]) => match(a, b) !== want).map(([a, b, want]) => a + " vs " + b + " = " + match(a, b) + " want " + want);
  // importers and exporters
  const imp = [];
  const expect = (name, cond, info) => { if (!cond) imp.push(name + ": " + JSON.stringify(info)); };
  let r = tr.detect("name,url,username,password,note\nGitHub,https://github.com/login,alice,pw1,hello\n");
  expect("chrome", r.items.length === 1 && r.items[0].login.username === "alice" && r.items[0].login.password === "pw1" && r.items[0].notes === "hello", r.items);
  r = tr.detect('"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\r\n"https://example.com","bob","p,w""2","","https://example.com","{x}","1","1","1"\r\n');
  expect("firefox", r.items.length === 1 && r.items[0].login.password === 'p,w"2' && r.items[0].name === "example.com", r.items);
  r = tr.detect("url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,Wifi key 42,Home Wi-Fi,Home,1\nhttps://a.com,u,p,,,A,Work\\Sub,0\n");
  expect("lastpass", r.items.length === 2 && r.items[0].type === "note" && r.items[0].notes === "Wifi key 42" && r.items[0].favorite && r.items[1].folder === "Work/Sub", r.items);
  r = tr.detect(JSON.stringify({ encrypted: false, folders: [{ id: "f1", name: "Bank" }], items: [
    { type: 1, name: "B", folderId: "f1", favorite: true, login: { username: "u", password: "p", totp: "JBSWY3DP", uris: [{ uri: "https://b.com" }] }, fields: [{ name: "PIN", value: "1234", type: 1 }] },
    { type: 2, name: "N", notes: "secret note" },
    { type: 3, name: "Visa", card: { cardholderName: "Ana", brand: "Visa", number: "4111111111111111", expMonth: "7", expYear: "2030", code: "123" } },
    { type: 4, name: "Me", identity: { firstName: "Ana", lastName: "Petrović", city: "Beograd", address2: "Sprat 2", address3: "Stan 5" } },
    { type: 99, name: "unknown is skipped" }] }));
  expect("bitwarden", r.items.length === 4 && r.items[0].folder === "Bank" && r.items[0].login.totp === "JBSWY3DP" && r.items[0].fields[0].hidden && r.items[1].type === "note" && r.items[2].card.number === "4111111111111111" && r.items[2].card.expYear === "2030" && r.items[2].login.username === "" && r.items[3].identity.last === "Petrović" && r.items[3].identity.address2 === "Sprat 2, Stan 5", r.items);
  r = tr.detect('<?xml version="1.0"?><KeePassFile><Meta><RecycleBinUUID>RB</RecycleBinUUID></Meta><Root><Group><UUID>R</UUID><Name>Root</Name>' +
    '<Entry><String><Key>Title</Key><Value>Top</Value></String><String><Key>Password</Key><Value ProtectInMemory="True">t</Value></String></Entry>' +
    '<Group><UUID>G</UUID><Name>Servers</Name><Entry><String><Key>Title</Key><Value>pve</Value></String><String><Key>UserName</Key><Value>root</Value></String>' +
    '<String><Key>Password</Key><Value ProtectInMemory="True">x&lt;y</Value></String><String><Key>URL</Key><Value>https://pve:8006</Value></String>' +
    '<String><Key>API key</Key><Value ProtectInMemory="True">k</Value></String></Entry>' +
    '<Group><UUID>G2</UUID><Name>Lab</Name><Entry><String><Key>Title</Key><Value>deep</Value></String><String><Key>Password</Key><Value>d</Value></String></Entry></Group></Group>' +
    '<Group><UUID>RB</UUID><Name>Recycle Bin</Name><Entry><String><Key>Title</Key><Value>gone</Value></String></Entry></Group></Group></Root></KeePassFile>');
  const kp = Object.fromEntries(r.items.map((i) => [i.name, i]));
  expect("keepass", r.items.length === 3 && kp.Top.folder === "" && kp.pve.folder === "Servers" && kp.pve.login.password === "x<y" && kp.pve.fields[0].hidden && kp.deep.folder === "Servers/Lab", r.items);
  const csv = tr.exportCSV([{ type: "login", name: "Q, \"quoted\"", folderName: "F", favorite: true, notes: "line1\nline2", login: { username: "u", password: "p\"w", urls: ["https://q.com", "https://r.com"], totp: "T" }, fields: [] }]);
  r = tr.detect(csv);
  expect("csv round trip", r.items.length === 1 && r.items[0].name === 'Q, "quoted"' && r.items[0].login.password === 'p"w' && r.items[0].login.urls.length === 2 && r.items[0].notes === "line1\nline2" && r.items[0].folder === "F" && r.items[0].login.totp === "T", r.items);
  // own export: leading apostrophes and formula characters come back exactly,
  // fields keep line breaks, ":" in names and the hidden flag
  const tricky = ["'-x9", "-x9", "=1+1", "''=x", "'plain", "@home", "+381"];
  const own = tr.exportCSV(tricky.map((p, i) => ({ type: "login", name: "T" + i, login: { username: p, password: p, urls: [], totp: "" },
    fields: [{ name: "a:b", value: "line1\nline2", hidden: true }, { name: "PIN", value: p, hidden: false }] })));
  r = tr.detect(own);
  expect("csv apostrophes", r.items.length === tricky.length && r.items.every((it, i) => it.login.password === tricky[i] && it.login.username === tricky[i]), r.items.map((i) => i.login));
  expect("csv fields", r.items[0].fields.length === 2 && r.items[0].fields[0].name === "a:b" && r.items[0].fields[0].value === "line1\nline2" && r.items[0].fields[0].hidden && !r.items[0].fields[1].hidden && r.items[0].fields[1].value === "'-x9", r.items[0].fields);
  expect("csv formula guard", own.includes(",'-x9,") && own.includes(",'''=x,") && own.includes(",'=1+1,"), own);
  // formulas behind ";", a tab or a line break inside a cell: Excel with ";"
  // as list separator runs them there; they come back exactly, lists in notes stay readable
  const inner = ["x;=1+1;y", "a, b;\"=2+2;c", "l\n=3+3", "l\r\n@SUM(1)", "t\t=7+7", "x;'=4", "x;''=4", "=1;=2\n=3", "\t=1", "x;-1+cmd|' /c calc'!A1", "x;'plain", "x;", "- one\n- two\n+381 11"];
  const guarded = tr.exportCSV(inner.map((p, i) => ({ type: "login", name: "I" + i, notes: p, login: { username: "u", password: p, urls: [], totp: "" }, fields: [{ name: "f", value: p, hidden: false }] })));
  r = tr.detect(guarded);
  expect("csv inner round trip", r.items.length === inner.length && r.items.every((it, i) => it.login.password === inner[i] && it.notes === inner[i] && it.fields.length === 1 && it.fields[0].value === inner[i]), r.items.map((i) => [i.login.password, i.fields]));
  expect("csv inner guard", !/[;\t\r\n]"*[=@]/.test(guarded) && guarded.includes(";'-1+cmd|") && guarded.includes("'- one\n- two\n+381 11"), guarded);
  // an export of 0.9.16 and older has no marker: apostrophes inside cells are part of the value
  r = tr.detect("folder,favorite,type,name,url,username,password,totp,notes,fields,passzit_fields\n,,login,O,,u,x;'=1,,,,\n");
  expect("export without marker", r.items[0].login.password === "x;'=1", r.items);
  // other programs' CSV: an apostrophe is part of the value
  r = tr.detect("name,url,username,password\nA,https://a.com,u,'-x9\n");
  expect("foreign apostrophe", r.items[0].login.password === "'-x9", r.items);
  // an export of an older PassZit (ten columns): one apostrophe before a formula character comes off
  r = tr.detect("folder,favorite,type,name,url,username,password,totp,notes,fields\n,,login,O,,u,'-x9,,,PIN: 1\n");
  expect("older export", r.items[0].login.password === "-x9" && r.items[0].fields[0].name === "PIN" && r.items[0].fields[0].value === "1", r.items);
  // Proton Pass: the user name wins over the e-mail address, which is kept
  r = tr.detect("name,url,email,username,password,note,totp,createTime,modifyTime,vault\nP,\"https://p.example/a?x=1,2\",me@x.com,boss,pw,n,T,1700,1701,Work\n");
  expect("proton csv", r.items[0].login.username === "boss" && r.items[0].login.urls.length === 1 && r.items[0].login.urls[0] === "https://p.example/a?x=1,2" && r.items[0].folder === "Work" && r.items[0].login.totp === "T" &&
    r.items[0].fields.length === 1 && r.items[0].fields[0].name === "email" && r.items[0].fields[0].value === "me@x.com", r.items);
  // only an e-mail address: it is the user name
  r = tr.detect("name,url,email,username,password\nP,https://p.example,me@x.com,,pw\n");
  expect("proton csv email", r.items[0].login.username === "me@x.com" && r.items[0].fields.length === 0, r.items);
  // Dashlane: the authenticator key and the further user names are kept
  r = tr.detect("username,username2,username3,title,password,note,url,category,otpSecret\nu1,u2,,D,pw,,https://d.example,Cat,JBSWY3DPEHPK3PXP\n");
  expect("dashlane csv", r.items[0].login.totp === "JBSWY3DPEHPK3PXP" && r.items[0].login.username === "u1" && r.items[0].fields.length === 1 && r.items[0].fields[0].value === "u2" && r.items[0].folder === "Cat", r.items);
  // Chrome, Firefox and Bitwarden: as before, nothing about dates or ids
  r = tr.detect("name,url,username,password,note\nC,https://c.example/login,u,pw,hi\n");
  expect("chrome csv", r.items[0].login.urls[0] === "https://c.example/login" && r.items[0].notes === "hi" && r.items[0].fields.length === 0, r.items);
  r = tr.detect("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://f.example,u,pw,,https://f.example,{1},1,2,3\n");
  expect("firefox csv", r.items[0].login.password === "pw" && r.items[0].fields.length === 0, r.items);
  r = tr.detect('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nF,1,login,B,,"PIN: 1",0,"https://b.example,https://b2.example",u,pw,T\n');
  expect("bitwarden csv", r.items[0].login.urls.length === 2 && r.items[0].fields.length === 1 && r.items[0].favorite && r.items[0].login.totp === "T", r.items);
  // a column nobody knows, with something secret in it
  r = tr.detect("title,username,password,Card PIN\nX,u,pw,1234\n");
  expect("unknown column", r.items[0].fields.length === 1 && r.items[0].fields[0].hidden && r.items[0].fields[0].value === "1234", r.items);
  // RoboForm: "Pwd" is the password, its form fields and columns without a name stay hidden
  r = tr.detect("Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2,\nR,https://r.example,https://r.example,u,s3cret,n,/Work,\"Password$,s3cret2\",more\n");
  expect("roboform csv", r.items[0].login.password === "s3cret" && r.items[0].login.username === "u" && r.items[0].fields.length === 2 && r.items[0].fields.every((f) => f.hidden), r.items);
  // an organization of Bitwarden: collections are the folders; identities keep everything
  r = tr.detect(JSON.stringify({ encrypted: false, collections: [{ id: "c1", name: "Servers/Lab" }, { id: "c2", name: "Shared" }], items: [
    { type: 1, name: "one", collectionIds: ["c1"], login: { username: "u", password: "p" } },
    { type: 1, name: "two", collectionIds: ["c2", "c1", "gone"], login: { username: "u", password: "p" } },
    { type: 4, name: "id", collectionIds: null, identity: { title: "Dr", firstName: "A", middleName: "M", lastName: "B", ssn: "1", passportNumber: "2", licenseNumber: "3" } }] }));
  expect("bitwarden organization", r.items[0].folder === "Servers/Lab" && r.items[0].fields.length === 0 && r.items[1].folder === "Shared" && r.items[1].fields[0].value === "Shared, Servers/Lab", r.items);
  expect("bitwarden identity", r.items[2].identity.first === "A" && r.items[2].identity.title === "Dr" && r.items[2].identity.middle === "M" && r.items[2].fields.map((f) => f.name + (f.hidden ? "*" : "")).join() === "Social security number*,Passport number*,License number*", r.items[2]);
  // the history and the passkeys of Bitwarden come along, what cannot is counted
  {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const f = (x) => Object.assign({ credentialId: "01020304-0506-0708-090a-0b0c0d0e0f10", keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: pz.b64u(raw), rpId: "Shop.example", userHandle: "dXNlcg",
      userName: "ana", counter: "0", discoverable: "true", creationDate: "2026-05-01T10:00:00.000Z" }, x);
    const login = (...l) => ({ type: 1, name: "s", login: { username: "u", password: "p", passwordRevisionDate: "2026-06-01T00:00:00Z", fido2Credentials: l },
      passwordHistory: [{ password: "second", lastUsedDate: "2026-06-01T00:00:00Z" }, { password: "first", lastUsedDate: "2026-01-01T00:00:00Z" }, { password: null }] });
    r = tr.detect(JSON.stringify({ encrypted: false, items: [login(f(), f({ credentialId: "b64.AQID" })), login(f({ credentialId: "b64.AQID" })), login(f({ counter: "7" })), login(f({ keyValue: "PRIVATE" })), login(f({ credentialId: "c" })), { type: 99, name: "?" }] }));
    const k = r.items[0].passkey, h = r.items[0].history;
    let signs = false;
    try {
      const key = await crypto.subtle.importKey("pkcs8", pz.unb64u(k.privateKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
      const s = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(3));
      signs = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, kp.publicKey, s, new Uint8Array(3));
    } catch (e) { signs = String(e); }
    expect("bitwarden passkey", signs === true && k.credentialId === "AQIDBAUGBwgJCgsMDQ4PEA" && k.rpId === "shop.example" && k.userHandle === "dXNlcg" && k.userName === "ana" && r.items[1].passkey.credentialId === "AQID", [k, signs]);
    expect("bitwarden: what is left out", r.passkeys === 4 && r.unknown === 1 && r.items.length === 5 && !r.items[2].passkey && !r.items[3].passkey && !r.items[4].passkey, [r.passkeys, r.unknown]);
    expect("bitwarden history", h.map((x) => x.password).join() === "first,second" && h[1].changed === "2026-06-01T00:00:00.000Z" && r.items[0].passwordChanged === "2026-06-01T00:00:00.000Z", h);
  }
  // Bitwarden files with lists that are not lists
  r = tr.detect(JSON.stringify({ encrypted: false, folders: { a: 1 }, items: [{ type: 1, name: 5, folderId: "__proto__", login: { username: "u", uris: "https://x.com" }, fields: { name: "x" } }, null] }));
  expect("bitwarden shapes", r.items.length === 1 && r.items[0].name === "5" && r.items[0].login.urls.length === 0 && r.items[0].fields.length === 0 && r.items[0].folder === "", r.items);
  const enc = await tr.exportEncrypted({ version: 1, items: [{ name: "x" }] }, "export-password-1", { alg: "argon2id", m: 19456, t: 2, p: 1 });
  const det = tr.detect(enc);
  const back = await tr.importEncrypted(det.encrypted, "export-password-1");
  let wrong = "opened";
  try { await tr.importEncrypted(det.encrypted, "wrong-password-1"); } catch (e) { wrong = e.name; }
  expect("encrypted export", back.items[0].name === "x" && wrong === "DecryptError" && !enc.includes('"x"'), { back, wrong });
  try { tr.detect("just some text"); imp.push("garbage accepted"); } catch (e) { /* refused */ }
  // small things of 0.9.14
  const totp = await import("/static/pz/totp.js");
  const gen = await import("/static/pz/generator.js");
  const { exact } = await import("/ext/domain.js");
  expect("otpauth label", totp.parse("otpauth://totp/50%?secret=JBSWY3DPEHPK3PXP").label === "50%");
  expect("strength", gen.entropy({ length: 20, lower: false, upper: false, digits: false, symbols: false }) === gen.entropy({ length: 20, lower: true, upper: false, digits: false, symbols: false }));
  const f = pz.kdfAtLeast({ alg: "argon2id", m: 19456, t: 5, p: 1 });
  expect("kdf floor", f.m === 65536 && f.t === 5 && pz.kdfAtLeast({ alg: "pbkdf2", t: 600000 }).alg === "argon2id" && pz.kdfAtLeast(null).m === 65536 && pz.kdfAtLeast({ alg: "argon2id", m: 262144, t: 3, p: 4 }).m === 262144, f);
  const { localNet } = await import("/ext/domain.js");
  expect("local network", localNet("http://router.lan/") && localNet("http://fritz.box/") && localNet("http://nas.local:5000/") && !localNet("https://nas.local/") && !localNet("http://localhost:8080/") && !localNet("http://127.0.0.1/") && !localNet("http://shop.example/") &&
    !exact("http://router.lan", "http://router.lan/") && exact("http://127.0.0.1:81", "http://127.0.0.1:81/"));
  r = tr.detect('name,url,username,password\nM,"https://a.example,b.example",u,p\n');
  expect("mixed addresses", r.items[0].login.urls.length === 2, r.items);
  const card = (n) => ({ type: "card", name: "Visa", card: { number: n } });
  expect("same name, other card", tr.dedupeKey(card("1")) !== tr.dedupeKey(card("2")) && tr.dedupeKey(card("1")) === tr.dedupeKey(card("1")));
  expect("local network with a trailing dot", localNet("http://nas./") && localNet("http://server.local./") && !localNet("http://shop.example./"));
  const { tidyItem, vaultKeyState, vaultKeySeen } = await import("/static/pz/item.js");
  const good = { type: "login", name: "N", x: { any: [1] }, login: { username: "u", password: "p", urls: ["a"], totp: "", later: 5 }, fields: [{ name: "a", value: "b", hidden: true }], history: [{ password: "o", changed: "c" }],
    attachments: [{ id: "i", name: "f", size: 3, key: "k", doc: true }], doc: { file: { id: "i", key: "k", size: 2 }, preview: "p", updated: "u" }, connect: { tool: "ssh", host: "h", port: 22 }, passkey: { rpId: "r", signCount: 0 }, rotation: { days: 90 }, card: null };
  expect("a right item stays as it is", tidyItem(good) === good);
  const odd = tidyItem({ type: "login", name: 7, notes: { a: 1 }, login: { username: 1, password: [1], urls: 1 }, fields: "x", history: [1, { password: 2 }], attachments: 5, doc: 1, connect: { host: 1, port: "x", tool: null }, card: 3, identity: { first: {}, last: "L" }, later: 1 });
  expect("a wrong item gets the right shape", odd.name === "7" && odd.notes === "" && odd.login.username === "1" && odd.login.password === "" && odd.login.urls.length === 1 && odd.login.urls[0] === "1" &&
    odd.fields.length === 0 && odd.history.length === 1 && odd.history[0].password === "2" && odd.attachments.length === 0 && odd.doc === null && odd.connect.host === "1" && odd.connect.port === 0 && odd.connect.tool === "" &&
    odd.card === null && odd.identity.first === "" && odd.identity.last === "L" && odd.later === 1, odd);
  const later = tidyItem({ type: "login", name: "N", login: { username: "u", password: "p", urls: [], totp: "", list: [1] }, passkey: { rpId: "r", extra: [2] }, connect: { host: "h", port: "2222" } });
  expect("what a later version adds stays, a port as text counts", later.login.list[0] === 1 && later.passkey.extra[0] === 2 && later.connect.port === 2222, later);
  expect("no item at all", tidyItem(5) === null && tidyItem([]) === null && tidyItem(null) === null);
  expect("vault keys move forward", vaultKeyState(null, 1, "a") === "new" && vaultKeyState({ v: 1, h: "a" }, 1, "a") === "same" && vaultKeyState({ v: 1, h: "a" }, 1, "b") === "old" &&
    vaultKeyState({ v: 1, h: "a" }, 2, "b") === "new" && vaultKeyState({ v: 1, h: "a" }, undefined, "b") === "old");
  let mem = null;
  for (const [ver, h] of [[1, "a"], [2, "b"], [3, "c"]]) mem = vaultKeySeen(mem, ver, h);
  expect("an earlier key under a higher version is still an earlier one", vaultKeyState(mem, 9, "a") === "old" && vaultKeyState(mem, 9, "b") === "old" && vaultKeyState(mem, 9, "c") === "same" && vaultKeyState(mem, 9, "d") === "new", mem);
  expect("exact", !exact("192.168.1.1", "http://192.168.1.1/") && !exact("192.168.1.1", "http://192.168.1.1:8080/") && !exact("http://nas", "http://nas/") && exact("https://192.168.1.1", "https://192.168.1.1/") &&
    exact("192.168.1.1", "https://192.168.1.1/") && !exact("192.168.1.1", "https://192.168.1.1:8443/") && exact("http://shop.example", "http://shop.example/") && exact("github.com", "https://github.com/login"));
  out.imports = imp;
  // mutation fuzzing of the importers (files people bring from other
  // programs): damaged input may be refused with an Error, never crash
  // otherwise, hang or give something that is not a list of items
  const fz = [];
  let seed = 7;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const junk = ['"', ",", "\n", "\r", "<", ">", "&", "{", "}", "[", "]", ":", "\\", "\u0000", "﻿", "&lt;", "<![CDATA[", "<!DOCTYPE x>", "1e999", "null"];
  const samples = ["name,url,username,password,note\nGitHub,https://github.com/login,alice,pw1,hello\n",
    '"url","username","password"\r\n"https://example.com","bob","p,w""2"\r\n',
    "url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,Wifi,Home,Home,1\n",
    JSON.stringify({ encrypted: false, folders: [{ id: "f1", name: "B" }], items: [{ type: 1, name: "B", folderId: "f1", login: { username: "u", password: "p", uris: [{ uri: "https://b.com" }] }, fields: [{ name: "PIN", value: "1", type: 1 }] }, { type: 3, name: "V", card: { number: "4111" } }] }),
    '<?xml version="1.0"?><KeePassFile><Root><Group><Name>R</Name><Entry><String><Key>Title</Key><Value>t</Value></String></Entry><Group><Name>S</Name></Group></Group></Root></KeePassFile>',
    csv];
  const started = Date.now();
  for (const s of samples) {
    for (let i = 0; i < 300; i++) {
      let m = s;
      for (let j = 1 + rnd(4); j > 0; j--) {
        const at = rnd(m.length + 1);
        const op = rnd(4);
        if (op === 0) m = m.slice(0, at) + junk[rnd(junk.length)] + m.slice(at);
        else if (op === 1) m = m.slice(0, at) + m.slice(at + 1 + rnd(8));
        else if (op === 2) m = m.slice(0, at);
        else m = m.slice(0, at) + m.slice(rnd(m.length)) ;
      }
      try {
        const res = tr.detect(m);
        if (!res || (!res.encrypted && !Array.isArray(res.items))) fz.push("no item list for " + JSON.stringify(m.slice(0, 80)));
      } catch (e) {
        if (!(e instanceof Error)) fz.push("non-Error thrown for " + JSON.stringify(m.slice(0, 80)));
      }
    }
  }
  // damaged encrypted exports and secret links must refuse, not open
  for (let i = 0; i < 40; i++) {
    const at = 20 + rnd(enc.length - 40);
    const m = enc.slice(0, at) + (enc[at] === "A" ? "B" : "A") + enc.slice(at + 1);
    // (a changed unused bit in the last base64 character decodes to the
    // same bytes: that file is not damaged)
    const same = (a, b) => pz.b64u(pz.unb64u(a)) === pz.b64u(pz.unb64u(b));
    try { const d = tr.detect(m); if (d.encrypted) { await tr.importEncrypted(d.encrypted, "export-password-1"); if (!same(d.encrypted.salt, det.encrypted.salt) || !same(d.encrypted.data, det.encrypted.data) || JSON.stringify(d.encrypted.kdf) !== JSON.stringify(det.encrypted.kdf)) fz.push("damaged export opened at " + at); } } catch (e) { if (!(e instanceof Error)) fz.push("non-Error from damaged export"); }
  }
  if (Date.now() - started > 60000) fz.push("importer fuzzing took " + (Date.now() - started) + " ms");
  out.fuzzImports = fz;
  // TOTP: RFC 6238 test vectors (T = 59 s, 8 digits) and otpauth addresses
  const tv = [];
  for (const [alg, b32, want] of c.totp) {
    const cfg = totp.parse("otpauth://totp/x?secret=" + b32 + "&algorithm=" + alg + "&digits=8");
    const r2 = await totp.code(cfg, 59000);
    if (r2.value !== want || r2.remaining !== 1) tv.push(alg + " " + r2.value + " want " + want);
  }
  const plain = await totp.code(totp.parse(c.totp[0][1].toLowerCase().replace(/(.{4})/g, "$1 ")), 1111111109000);
  if (plain.value !== "081804") tv.push("plain base32 " + plain.value);
  out.totp = tv;
  // SSH keys made in the browser are checked by Go
  out.ssh = await sshkey.generate("test@passzit");
  // secret links: open again, with and without a password
  const s1 = await sl.sealSend({ text: "hello" }, "");
  out.send1 = (await sl.openSend(s1.id, s1.fragment, "", s1.data)).text === "hello" && s1.auth === "";
  const s2 = await sl.sealSend({ text: "pw" }, "secret pass");
  let wrongPw = false;
  try { await sl.openSend(s2.id, s2.fragment, "other", s2.data); } catch (e) { wrongPw = true; }
  out.send2 = wrongPw && (await sl.openSend(s2.id, s2.fragment, "secret pass", s2.data)).text === "pw" && s2.auth === (await sl.proofFor(s2.id, s2.fragment, "secret pass")).auth && s2.auth.length === 43 && s1.link.length === 43 && s1.link === (await sl.proofFor(s1.id, s1.fragment, "")).link && s1.link !== (await sl.proofFor(s1.id, s1.fragment.slice(0, -1), "")).link;
  // QR codes (authenticator keys) are read by qr.wasm
  out.qr = (await qr.readQR(await (await fetch("/qr.png")).blob())).join("|");
  // the lock after inactivity: the last activity of any tab counts
  const cm = await import("/static/pz/common.js");
  const idle = [];
  localStorage.setItem("pz.active", String(Date.now() - 61000));
  if (cm.idleLeft() !== null) idle.push("locks although it is off");
  document.body.dataset.lock = "1";
  if (cm.idleLeft() !== 0) idle.push("over, but not locked");
  cm.touch(true);
  if (!(cm.idleLeft() > 55000)) idle.push("activity does not count");
  localStorage.setItem("pz.active", String(Date.now() + 3600000));
  if (cm.idleLeft() !== 0) idle.push("a time in the future");
  localStorage.removeItem("pz.active");
  if (cm.idleLeft() !== 0) idle.push("no time at all");
  delete document.body.dataset.lock;
  // weaker key derivation than before: a question, and only a yes lowers it
  const strong = { alg: "argon2id", m: 65536, t: 3, p: 1 }, weak = { alg: "argon2id", m: 19456, t: 2, p: 1 };
  const answer = async (text) => { for (let i = 0; i < 50; i++) { const b = [...document.querySelectorAll("dialog[open] button")].find((x) => x.textContent.trim() === text); if (b) { b.click(); return; } await new Promise((r) => setTimeout(r, 20)); } idle.push("no question"); };
  await cm.kdfAsk("K@x.com", weak); // nothing known yet
  cm.kdfKeep("K@x.com", strong);
  await cm.kdfAsk("k@x.com ", strong);
  let refused = false;
  const q1 = cm.kdfAsk("k@x.com", weak).catch(() => { refused = true; });
  await answer("Cancel");
  await q1;
  if (!refused) idle.push("the weaker way without a yes");
  const q2 = cm.kdfAsk("k@x.com", weak);
  await answer("Use the weaker settings");
  await q2;
  cm.kdfKeep("k@x.com", weak);
  await cm.kdfAsk("k@x.com", weak);
  if (document.querySelector("dialog[open]")) idle.push("asked again after the yes");
  expect("idle and key derivation", idle.length === 0, idle);
  {
  // 0.9.21: a "__proto__" somebody wrote into an item appears nowhere
  const creds = await import("/static/pz/creds.js");
  const ak = pz.random(32), aadX = pz.AAD.item("v", "i");
  const evil = '{"type":"login","name":"x","login":{"urls":[]},"source":{"kind":"personal"},"connect":{"tool":"ssh","host":"h","__proto__":{"port":2222}},"logins":[{"id":"a","\\u005f_proto__":{"ssh":1}}],"__proto__":{"notes":"n"}}';
  const opened = await pz.openJSON(ak, await pz.seal(ak, pz.utf8(evil), aadX), aadX);
  const lent = creds.borrow(tidyItem(opened), { data: { login: { username: "u", password: "p" } } });
  expect("no prototype from an item", opened.notes === undefined && opened.logins[0].ssh === undefined && opened.connect.port === undefined && lent.connect.port === 0 && lent.connect.host === "h" && lent.connect.tool === "ssh", { opened, lent });
  const raw = JSON.parse(evil); // even when it was not taken out before
  const lent2 = creds.borrow(raw, { data: { login: {} } });
  expect("what is opened is what was asked", creds.targetOf(raw) === creds.targetOf(lent2) && lent2.connect.port === 0, lent2);
  // an import skips only what adds nothing
  const mine = (o, l) => ({ data: Object.assign({ type: "login", name: "Shop", notes: "a note", fields: [{ name: "PIN", value: "1" }] }, o, { login: Object.assign({ username: "u", password: "p", urls: ["https://shop.example/", "https://b.example"], totp: "JBSW Y3DP" }, l) }) });
  const there = tr.inVault([mine({}, { totp: "" }), mine({})]);
  const same = [{}, { notes: "" }, { fields: [] }], more = [{ notes: "another" }, { fields: [{ name: "PIN", value: "2" }] }, { passkey: { credentialId: "c" } }, { connect: { tool: "ssh", host: "h", port: 22 } }, { attachments: [{ id: "x" }] },
    { history: [{ password: "old" }] }, { source: { kind: "personal" } }, { rotation: { days: 90 } }, { connect: { host: "h" } }, { notes: "a no" }];
  expect("an import that adds nothing is skipped", same.every((o) => there(mine(o).data)) && there(mine({}, { totp: "jbswy3dp" }).data) && there(mine({}, { urls: ["https://shop.example/"] }).data));
  expect("an import that adds something is kept", more.every((o) => !there(mine(o).data)) && !there(mine({}, { totp: "OTHER" }).data) && !there(mine({}, { urls: ["https://shop.example/", "https://new.example"] }).data) && !there(mine({}, { password: "x" }).data));
  }
  // documentation pages keep plain formatting only (docs.js)
  const docs = await import("/static/pz/docs.js");
  const pic = "11111111-2222-4333-8444-555555555555";
  out.docClean = docs.cleanHTML('<h1 onclick="x">T</h1><p style="color:red">Hi <strong>there</strong><script>alert(1)</script><img src="x" onerror="alert(1)" data-att="' + pic + '"><img data-att="99999999-2222-4333-8444-555555555555"><a href="javascript:alert(1)">bad</a> <a href="https://e.example/x" onclick="1">ok</a><iframe src="https://e.example"></iframe><svg><circle/></svg></p><style>*{}</style><table><tr><td colspan="2" class="z">c</td></tr></table>', new Map([[pic, {}]]));
  // every page script and extension module must at least parse
  out.syntax = [];
  for (const m of ["/static/pz/vault.js", "/static/pz/idle.js", "/static/pz/auth.js", "/static/pz/account.js", "/static/pz/genpage.js", "/static/pz/genui.js", "/static/pz/common.js", "/static/pz/sharing.js", "/static/pz/keys.js", "/static/pz/sends.js", "/static/pz/sendlink.js", "/static/pz/emergency.js", "/static/pz/qr.js", "/static/pz/requests.js", "/static/pz/docs.js",
    "/ext/test/harness.js", "/ext/popup.js", "/ext/background.js", "/ext/client.js", "/ext/ext.js", "/ext/domain.js"]) {
    try { await import(m); } catch (e) { if (e instanceof SyntaxError) out.syntax.push(m + ": " + e.message); }
  }
  out.uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(pz.uuid());
} catch (e) {
  out.error = String(e && e.stack || e);
}
document.getElementById("result").textContent = JSON.stringify(out);
await fetch("/result", { method: "POST", body: JSON.stringify(out) });
