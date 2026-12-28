// What a page shows and which of its fields ask for a one-time code. This
// file runs in the page's isolated world (the page cannot reach it): right
// before PassZit fills something (background.js), and with capture.js.
globalThis.pzFields = (() => {
  // visible tells whether a person can see the field, now or after
  // scrolling: a page must not get values into fields it hides. Hidden also
  // counts: a see-through parent, a parent that cuts it off (no height,
  // clip-path), and a place next to the window.
  function visible(el) {
    let box = el.getBoundingClientRect();
    if (box.width < 8 || box.height < 6 || getComputedStyle(el).visibility !== "visible") return false;
    let opacity = 1, cut = false, away = false, esc = "", touch = true;
    for (let n = el; n && n.nodeType === 1; n = n.assignedSlot || n.parentElement || (n.getRootNode() && n.getRootNode().host)) {
      const cs = getComputedStyle(n);
      if (cs.display === "none") return false;
      if (n === el) touch = cs.pointerEvents !== "none";
      opacity *= parseFloat(cs.opacity || "1");
      const faded = /opacity\(\s*([\d.]+)(%?)\s*\)/.exec(cs.filter || "");
      if (faded) opacity *= parseFloat(faded[1]) / (faded[2] ? 100 : 1);
      if (!(opacity > 0.1)) return false;
      if ((cs.clipPath && cs.clipPath !== "none") || (cs.clip && cs.clip !== "auto")) cut = true;
      const holds = cs.transform !== "none" || cs.perspective !== "none" || (cs.filter && cs.filter !== "none") || /paint|layout|strict|content/.test(cs.contain || "");
      const own = holds || (esc === "absolute" ? cs.position !== "static" : esc !== "fixed");
      const root = n === document.body || n === document.documentElement;
      if (n !== el && !root && own && (cs.overflowX !== "visible" || cs.overflowY !== "visible")) {
        const p = n.getBoundingClientRect();
        const outX = Math.min(box.right, p.right) - Math.max(box.left, p.left) < Math.min(6, box.width);
        const outY = Math.min(box.bottom, p.bottom) - Math.max(box.top, p.top) < Math.min(6, box.height);
        if (outX || outY) {
          // out of sight in a part of the page the user can scroll
          const can = (o, more) => (o === "auto" || o === "scroll") && more > 1;
          if (p.width < 40 || p.height < 24 || (outX && !can(cs.overflowX, n.scrollWidth - n.clientWidth)) || (outY && !can(cs.overflowY, n.scrollHeight - n.clientHeight))) return false;
          away = true;
          box = p;
        }
      }
      if (own) esc = cs.position === "fixed" || cs.position === "absolute" ? cs.position : "";
    }
    const w = document.documentElement.clientWidth || innerWidth, h = document.documentElement.clientHeight || innerHeight;
    // (a tab that was never shown may have no size yet)
    if (w > 0 && (box.right <= 4 || box.left >= w - 4)) return false;
    if (box.bottom + scrollY <= 4) return false;
    const mid = box.top + box.height / 2;
    if (away || !touch || !(w > 0 && h > 0) || mid < 0 || mid >= h) return !cut;
    // what the browser has at that place, also below other parts (a banner
    // over the whole page hides the form only for the moment)
    return [0.5, 0.25, 0.75, 0.08, 0.92].some((f) => {
      const x = box.left + box.width * f;
      return x >= 0 && x < w && document.elementsFromPoint(x, mid).includes(el);
    });
  }

  const textual = (i) => ["text", "email", "tel", "url", ""].includes((i.getAttribute("type") || "").toLowerCase());
  const split = (s) => String(s || "").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_\-.:[\]]+/g, " ");
  const labels = (i) => [...(i.labels || [])].map((l) => l.textContent).join(" ").slice(0, 300);
  const names = (i) => [i.name, i.id, i.getAttribute("placeholder"), i.getAttribute("aria-label")].map(split).join(" ");
  const complete = (i) => (i.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);

  const SURE = /(^|[^a-z0-9])(otp|totp|2fa|mfa|tfa|two ?factor|authenticator)([^a-z0-9]|$)/i;
  const CODE = /(^|[^a-z])(code|kod|passcode|pin|token|one ?time|verif[a-z]*)([^a-z]|$)|sicherheitscode|einmal/i;
  const PERSON = /user|benutzer|korisn|member|customer|client|kunde|account|login ?(name|id)|e ?mail/i;
  const PERSON_CODE = /(user|benutzer|korisn|member|customer|client|kunden)[a-z]* ?(code|kod|id)([^a-z]|$)|(code|kod) (client|utilisateur|korisn)/i;

  // sureCode: certainly a field for a one-time code; maybeCode: may be one,
  // so it is no user name either.
  function sureCode(i) {
    if (complete(i).includes("one-time-code") || i.maxLength === 1) return true;
    return SURE.test(names(i)) && !/(user|login) ?name/i.test(names(i));
  }
  function maybeCode(i) {
    if (sureCode(i)) return true;
    if (i.type === "email" || /username|email/.test(complete(i).join(" "))) return false;
    if (PERSON_CODE.test(names(i))) return false;
    if (PERSON.test(names(i)) && !/(code|kod|token|pin)([^a-z]|$)/i.test(names(i))) return false;
    return CODE.test(names(i) + " " + split(labels(i))) || (i.inputMode === "numeric" && i.maxLength > 0 && i.maxLength <= 8);
  }

  const usable = () => [...document.querySelectorAll("input")].filter((i) => !i.disabled && !i.readOnly && visible(i));

  // clearCode finds the one field (or the box per digit) of the page that
  // without doubt asks for the code of an authenticator app, to fill it
  // without a click: { fields } or null. form: only in this form (null: the
  // fields outside of any form); undefined: anywhere, but not beside a
  // password field of another form or for a new password.
  function clearCode(form) {
    const all = usable();
    const text = all.filter((i) => textual(i) || i.type === "number");
    let hits = text.filter((i) => i.maxLength !== 1 && (complete(i).includes("one-time-code") || SURE.test(names(i) + " " + split(labels(i)))));
    if (!hits.length) {
      const boxes = text.filter((i) => i.maxLength === 1);
      if (boxes.length !== 6 || boxes.some((b) => b.form !== boxes[0].form)) return null;
      hits = [boxes];
    }
    if (hits.length !== 1) return null; // none, or not clear which
    const fields = [].concat(hits[0]), first = fields[0];
    if (fields.some((i) => i.value) || (form !== undefined && first.form !== form)) return null;
    const pw = all.filter((i) => i.type === "password");
    if (pw.length > 1 || pw.some((p) => p.form !== first.form || complete(p).includes("new-password") || /new|confirm|repeat/i.test(names(p)))) return null;
    // the words around it: codes that come by message are not ours, and a
    // payment or a change of the second factor needs a look of the user
    let part = first.form || first.parentElement;
    for (let n = 0; !first.form && part && part.parentElement && part.parentElement !== document.body && n < 4; n++) part = part.parentElement;
    const words = [document.title, ...[...document.querySelectorAll("h1, h2")].slice(0, 5).map((x) => x.textContent), part ? part.innerText : ""].join(" \n ").replace(/\s+/g, " ").slice(0, 6000);
    if (/coupon|voucher|promo|discount|gutschein|rabatt|kupon|vau[cč]er|popust/i.test(words + " " + names(first))) return null;
    const app = /authenticator|authentifizierungs.{0,3}app|authentifikator|autentifikator|application d.authentification|aplikacij\w* za autentif|\btotp\b/i.test(words);
    if (!app && /\bsms\b|text message|(code|kod)[^.!?]{0,80}(sent|e-?mail|phone number|poslat|poslali|gesendet|geschickt|envoy|enviad|inviat)|(sent|e-?mailed|poslat|poslali|gesendet|geschickt|envoy|enviad|inviat)[^.!?]{0,80}(code|kod)/i.test(words)) return null;
    if (/(disable|turn off|switch off|deactivate|remove|isklju[cč]|deaktivier|ausschalt|d[eé]sactiv|desactiv|disattiv)[^.!?]{0,60}(two|2fa|mfa|factor|authent|autent|zwei|dva|dvo|faktor|deux|dos|due)/i.test(words)) return null;
    if (/\b(payment|transfer|withdraw\w*|iban|checkout|purchase|pay now|pla[cć]anj\w*|uplat\w*|[uü]berweisung|zahlung|paiement|virement|pago|pagamento|bonifico)\b/i.test(words)) return null;
    // (a new key is being set up: the code of the saved one would be wrong)
    if (/\bqr\b|qr.?code|\bscan|skenir/i.test(words) || document.querySelector('[autocomplete*="cc-"]')) return null;
    return { fields };
  }

  function setValue(el, v) {
    el.focus();
    const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // putCode writes the code into what clearCode found.
  function putCode(hit, code) {
    if (!hit || !/^\d{5,10}$/.test(code) || (hit.fields.length > 1 && hit.fields.length !== code.length)) return false;
    if (hit.fields.length === 1) setValue(hit.fields[0], code); else hit.fields.forEach((b, i) => setValue(b, code[i]));
    return true;
  }

  return { visible, usable, textual, sureCode, maybeCode, clearCode, putCode, setValue };
})();
