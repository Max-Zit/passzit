// What a page shows and which of its fields ask for a one-time code. This
// file runs in the page's isolated world (the page cannot reach it): right
// before PassZit fills something (background.js), and with capture.js.
globalThis.pzFields = (() => {
  // visible tells whether a person can see the field, now or after
  // scrolling: a page must not get values into fields it hides. Hidden also
  // counts: a see-through parent, a parent that cuts it off (no height,
  // clip-path), and a place next to the window. (What it cannot see: colors,
  // and pictures laid over the field.)
  function visible(el) {
    let box = el.getBoundingClientRect();
    if (box.width < 8 || box.height < 6 || getComputedStyle(el).visibility !== "visible") return false;
    let opacity = 1, cut = false, away = false, esc = "", touch = true;
    for (let n = el; n && n.nodeType === 1; n = n.assignedSlot || n.parentElement || (n.getRootNode() && n.getRootNode().host)) {
      const cs = getComputedStyle(n);
      if (cs.display === "none") return false;
      if (cs.display === "contents") continue; // no box: nothing of it counts
      if (n === el) touch = cs.pointerEvents !== "none";
      opacity *= parseFloat(cs.opacity || "1");
      for (const [, v, pc] of (cs.filter || "").matchAll(/opacity\(\s*([\d.]+)(%?)\s*\)/g)) opacity *= parseFloat(v) / (pc ? 100 : 1);
      if (!(opacity > 0.1) || emptyMask(cs.maskImage || cs.webkitMaskImage)) return false;
      if ((cs.clip && cs.clip !== "auto") || (cs.clipPath && cs.clipPath !== "none" && !inShape(cs.clipPath, n.getBoundingClientRect(), box))) cut = true;
      const is = (v) => !!v && v !== "none";
      const holds = [cs.transform, cs.perspective, cs.filter, cs.backdropFilter, cs.translate, cs.scale, cs.rotate].some(is) || /paint|layout|strict|content/.test(cs.contain || "") ||
        cs.contentVisibility === "auto" || /transform|translate|scale|rotate|perspective|filter|contain/.test(cs.willChange || "");
      const own = holds || (esc === "absolute" ? cs.position !== "static" : esc !== "fixed");
      const root = n === document.body || n === document.documentElement;
      if (n !== el && !root && own && (cs.overflowX !== "visible" || cs.overflowY !== "visible")) {
        const p = n.getBoundingClientRect();
        // (each direction on its own: one may cut and the other not)
        const outX = cs.overflowX !== "visible" && Math.min(box.right, p.right) - Math.max(box.left, p.left) < Math.min(6, box.width);
        const outY = cs.overflowY !== "visible" && Math.min(box.bottom, p.bottom) - Math.max(box.top, p.top) < Math.min(6, box.height);
        if (outX || outY) {
          // out of sight in a part of the page the user can scroll
          const can = (o, more) => (o === "auto" || o === "scroll") && more > 1;
          if ((cs.overflowX !== "visible" && p.width < 40) || (cs.overflowY !== "visible" && p.height < 24) || (outX && !can(cs.overflowX, n.scrollWidth - n.clientWidth)) || (outY && !can(cs.overflowY, n.scrollHeight - n.clientHeight))) return false;
          away = true;
          box = p;
        }
      }
      if (own) esc = cs.position === "fixed" || cs.position === "absolute" ? cs.position : "";
    }
    // (not clientHeight of the root: without a doctype that is another size)
    const w = innerWidth, h = innerHeight;
    // (a tab that was never shown may have no size yet)
    if (w > 0 && (box.right <= 4 || box.left >= w - 4)) return false;
    if (box.bottom + scrollY <= 4) return false;
    const mid = box.top + box.height / 2;
    // behind an open dialog nothing can be touched, but it is there
    const behind = !!el.closest("[inert]") || [...document.querySelectorAll("dialog[open]")].some((d) => d.matches(":modal") && !d.contains(el));
    if (away || !touch || behind || !(w > 0 && h > 0) || mid < 0 || mid >= h) return !cut;
    // what the browser has at that place, also below other parts (a banner
    // over the whole page hides the form only for the moment)
    return [0.5, 0.25, 0.75, 0.08, 0.92].some((f) => {
      const x = box.left + box.width * f;
      return x >= 0 && x < w && document.elementsFromPoint(x, mid).includes(el);
    });
  }

  // emptyMask: a mask of nothing but see-through colors.
  function emptyMask(m) {
    if (!m || m === "none" || /url\(|image/.test(m.replace(/[a-z-]*gradient/g, ""))) return false;
    const colors = m.match(/transparent|rgba?\([^)]*\)|(?:color|hsla?|oklch|oklab|lab|lch)\([^)]*\)/g) || [];
    return colors.length > 0 && colors.every((c) => c === "transparent" || /[,\/]\s*0(\.0\d*)?%?\s*\)$/.test(c) && /rgba|\//.test(c));
  }

  // inShape tells whether the middle of the field lies inside a clip-path of
  // the box p; what it cannot read counts as outside.
  function inShape(shape, p, box) {
    const m = /^(inset|polygon|circle|ellipse)\((.*)\)$/.exec(shape.trim());
    if (!m || /calc|min|max|var/.test(m[2])) return false;
    const len = (v, size) => (/^-?[\d.]+%$/.test(v) ? parseFloat(v) * size / 100 : /^-?[\d.]+(px)?$/.test(v) ? parseFloat(v) : NaN);
    const x = (box.left + box.right) / 2 - p.left, y = (box.top + box.bottom) / 2 - p.top;
    if (m[1] === "inset") {
      const v = m[2].split(" round ")[0].trim().split(/\s+/);
      const [t, r, b, l] = [v[0], v[1] || v[0], v[2] || v[0], v[3] || v[1] || v[0]];
      return y > len(t, p.height) && x < p.width - len(r, p.width) && y < p.height - len(b, p.height) && x > len(l, p.width);
    }
    if (m[1] === "polygon") {
      const pts = m[2].replace(/^(nonzero|evenodd),\s*/, "").split(",").map((q) => { const [a, b] = q.trim().split(/\s+/); return [len(a, p.width), len(b, p.height)]; });
      if (pts.some((q) => !(isFinite(q[0]) && isFinite(q[1])))) return false;
      let inside = false;
      for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
        if ((pts[i][1] > y) !== (pts[j][1] > y) && x < (pts[j][0] - pts[i][0]) * (y - pts[i][1]) / (pts[j][1] - pts[i][1]) + pts[i][0]) inside = !inside;
      }
      return inside;
    }
    const [size, at] = m[2].split(/\s*\bat\s+/), c = (at || "50% 50%").trim().split(/\s+/);
    const cx = len(c[0], p.width), cy = len(c[1] || "50%", p.height), rs = size.trim().split(/\s+/);
    const rx = len(rs[0], m[1] === "circle" ? Math.hypot(p.width, p.height) / Math.SQRT2 : p.width), ry = m[1] === "circle" ? rx : len(rs[1] || "", p.height);
    return ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 < 1;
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

  // sureCode: certainly a field for a one-time code. codeWord: something
  // calls it a code, so it is no user name either.
  function sureCode(i) {
    if (complete(i).includes("one-time-code") || i.maxLength === 1) return true;
    return SURE.test(names(i)) && !/(user|login) ?name/i.test(names(i));
  }
  function codeWord(i) {
    if (sureCode(i)) return true;
    if (i.type === "email" || /username|email/.test(complete(i).join(" "))) return false;
    if (PERSON_CODE.test(names(i))) return false;
    if (PERSON.test(names(i)) && !/(code|kod|token|pin)([^a-z]|$)/i.test(names(i))) return false;
    return CODE.test(names(i) + " " + split(labels(i)));
  }

  // userField picks the user name among the text fields before the password
  // (the nearest first): the one that looks like it, else the nearest that
  // is no code. A short number may be either: it is the user name when it is
  // the only field there (customer numbers).
  function userField(before) {
    const short = (i) => i.inputMode === "numeric" && i.maxLength > 0 && i.maxLength <= 8;
    const looks = (i) => i.type === "email" || /username|email/.test(i.autocomplete || "") ||
      /user|login|mail|account|benutzer|korisn/i.test((i.name || "") + " " + (i.id || "") + " " + (i.placeholder || "") + " " + (i.getAttribute("aria-label") || ""));
    const can = before.filter((i) => !codeWord(i));
    return can.find(looks) || can.find((i) => !short(i)) || (before.length === 1 ? can[0] : null) || null;
  }

  const usable = () => [...document.querySelectorAll("input")].filter((i) => !i.disabled && !i.readOnly && visible(i));

  // plain is a text without case, Latin accents and signs that join words, for
  // the word lists below.
  const plain = (s) => String(s || "").normalize("NFD").replace(/(\p{Script=Latin})\p{M}+/gu, "$1").normalize("NFC").toLowerCase().replace(/ł/g, "l").replace(/đ/g, "d").replace(/ı/g, "i").replace(/[_\s\u2010-\u2015’'-]+/g, " ");
  // begin: a word that starts so (plurals and endings too), in any script
  const begin = (list) => new RegExp("(?<![\\p{L}\\p{N}])(?:" + list + ")", "u");
  const whole = (list) => new RegExp("(?<![\\p{L}\\p{N}])(?:" + list + ")(?![\\p{L}\\p{N}])", "u");

  // SIGN_IN: the page says that somebody signs in.
  const SIGN_IN = begin("log ?in|log ?on|logging in|sign ?in|signing in|anmeld|einlogg|connexion|se connecter|iniciar sesion|inicio de sesion|acceder|acceso|accedi|accesso|iniciar sessao|inicio de sessao|entrar|inlog|aanmeld|zalog|logowan|prihlas|prijav|ulogu|войти|вход|войдите|авториз|giris|oturum|登录|登入|登陆|ログイン|サインイン");
  const SIGN_IN_PATH = /(^|[/._-])(log-?in|sign-?in|log-?on|sessions?|auth|authenticate|sso|challenge|checkpoint|two-?factor|2fa|mfa|otp|totp|verify|anmelden|prijava|connexion|acceso|accesso)(?=[/._-]|$)/i;

  // RECOVERY: a field for another kind of code.
  const RECOVERY = /recover|backup|back up|rescue|scratch|emergency|wiederherstell|notfall|ersatz|oporav|rezerv|respaldo|secours|recuper|herstel|zapasow|awaryjn|zalozn|obnov|yedek|kurtar|восстанов|резерв|备用|恢复|復旧|バックアップ/;

  // What must not get a code by itself. One look of the user is worth more
  // than a click saved: any of these words, and PassZit leaves it.
  const NOT = [
    // codes that come by message
    begin("sms|smses|mms|смс|text messag|texted|text you|whats ?app|viber|telegram|e ?posta|kisa mesaj|textnachricht|courriel|correo|electronic mail|elektronsk|почт|письм|phone number|to your phone|phone ending|(re)?send (me )?(a |the |an? ?other |new )*(new )?code"),
    /短信|邮件|邮箱|手机|メール|電話/,
    begin("sent|resent|poslal|poslat|saljemo|gesendet|geschickt|zugesandt|enviad|enviamos|enviou|inviat|verzonden|verstuurd|gestuurd|toegestuurd|wyslal|wyslan|odeslal|odeslan|zaslal|отправил|отправлен|выслал|прислал|gonderdi|gonderil|gondermis"),
    whole("envoyee?s?"),
    /发送|送信|发到/,
    // switching the second factor off or on, a new key, settings
    begin("disabl|deactiv|desactiv|disattiv|deaktiv|(turn|switch)(ing|ed)? (off|on)|turn it off|remov|delet|ausschalt|abschalt|entfern|losch|isklj|uklju|uklanj|uklon|obris|uitschakel|uitzet|uit te schakel|inschakel|verwijder|wylacz|wlacz|usun|vypn|zapn|odstran|devre disi|kapat|kaldir|etkinles|отключ|выключ|включ|удал|quitar|elimin|supprim|remover|remocao|rimuov|enabl|activat|activer|activar|ativar|ativac|aktiv|attiva|desativ|deslig|zet [^.]{0,60} uit(?![\\p{L}])|set(ting)? up|setup|einricht|setting|einstellung|podesavanj|parametres|impostazion|ajustes|configura|instelling|ustawien|nastaven|настройк|настроит|ayar|preferences"),
    /关闭|停用|启用|禁用|設定|设置|無効|有効|解除/,
    // changing the account
    begin("chang(e|ing) (your |the |my )?(pass|e ?mail|phone|number|user|login)|(passwort|kennwort|adresse|nummer) andern|promen|izmen|zmien|zmen|cambia|changer|modifi|wijzig|alterar|измен|смен|degistir"),
    /更改|変更/,
    begin("qr|scan|sken|skan|escane|сканир|tarayin"),
    /扫描|スキャン/,
    // money and other things to approve
    begin("pay(ment|ments|ing|out|outs)?(?![\\p{L}])|transfer|withdraw|iban|check ?out|purchas|buy|(your|the|this|place|confirm|my) order|approv|transact|transakt|transakc|transac|trasfer|zahlung|bezahl|zu zahlen|freigabe|freigeb|uberweis|bankuberweis|placanj|platit|uplat|isplat|prenos|kupovin|odobr|paie|payer|virement|achat|pago|pagar|pagam|compra|bonific|acquist|betal|overschrijv|overboek|goedkeur|platnos|przelew|zaplac|platb|prevod|плат[её]|оплат|перевод|перевест|подтвержден[а-я]* операц|odeme|havale|bitcoin|crypto|krypto"),
    /付款|支付|转账|支払|決済|振込|送金/,
    /(?<![\p{L}\p{N}])\d[\d.,\s]*(eur|euros?|usd|gbp|chf|rsd|bam|pln|zl|czk|kc|tl|rub|jpy|cny|btc|eth|[€$£¥₽₺])(?![\p{L}\p{N}])|[€$£¥₽₺]\s?\d/u,
    begin("coupon|voucher|promo|discount|gift|gutschein|rabat|rabais|kupon|vaucer|popust|descuento|cupon|cupom|desconto|sconto|korting|znizk|slev|скидк|купон|промокод|indirim"),
    /优惠|クーポン|割引/,
  ];
  const NOT_PATH = /(^|\/)(settings?|preferences|profile|billing|payments?|pay|transfers?|checkout|security|einstellungen|podesavanja)(?=[/._-]|$)/i;
  // the word e-mail may name the user name (a short label), not where a code went
  const MAIL = begin("e ?mail|mail");
  const MAILED = begin("(check|see|open|in|from|to) (your|the) (e ?)?mail|(by|via|per|par|por|preko|na|per) e ?mail|mailed|e ?mailed");

  const seen = (n) => (n.checkVisibility ? n.checkVisibility({ visibilityProperty: true }) : true);
  // around gives the text a person reads around the fields (plain): as much of
  // the page as belongs to them, without menus and the labels of other fields.
  function around(fields) {
    const first = fields[0];
    const read = (root) => {
      let far = false;
      const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT), out = [];
      let len = 0;
      for (let n = w.nextNode(); n && len < 20000; n = w.nextNode()) {
        const p = n.parentElement, s = n.nodeValue.trim();
        if (!s || !p || p.closest("nav, footer, script, style, noscript, select, textarea, [role=navigation], [role=contentinfo]") || !seen(p)) continue;
        const l = p.closest("label");
        if (l && l.control && !fields.includes(l.control)) continue;
        out.push(s);
        if (s.length > 30 && MAIL.test(plain(s.replace(/\S+@\S+/g, " ")))) far = true;
        len += s.length;
      }
      return { text: out.join(" "), far };
    };
    const part = first.form || first.parentElement;
    let got = read(part);
    for (let p = part.parentElement; p; p = p.parentElement) {
      const more = read(p);
      if (more.text.length > 1500) break;
      got = more;
    }
    const buttons = [...(first.form || document).querySelectorAll("input[type=submit], input[type=button]")].map((b) => b.value);
    const heads = [...document.querySelectorAll("h1, h2, h3, legend, [role=heading]")].filter(seen).slice(0, 12).map((x) => x.textContent);
    const words = plain([document.title, ...heads, ...buttons, got.text].join(" . ").replace(/\S+@\S+/g, " ").slice(0, 20000));
    return { words, mail: got.far || MAILED.test(words), named: MAIL.test(words) };
  }

  // clearCode finds the one field (or the box per digit) of the page that
  // without doubt asks for the code of an authenticator app at a sign-in, to
  // fill it without a click: { fields } or null. In doubt: null.
  // form: only in this form (null: the fields outside of any form);
  // undefined: anywhere. after: this is the page a login was just filled in,
  // or the next one.
  function clearCode(form, after) {
    const all = usable();
    const text = all.filter((i) => textual(i) || i.type === "number");
    const asks = (i) => complete(i).includes("one-time-code");
    let hits = text.filter((i) => i.maxLength !== 1 && (asks(i) || SURE.test(names(i) + " " + split(labels(i)))));
    if (!hits.length) {
      const boxes = text.filter((i) => i.maxLength === 1);
      if (boxes.length !== 6 || boxes.some((b) => b.form !== boxes[0].form)) return null;
      hits = [boxes];
    }
    if (hits.length !== 1) return null; // none, or not clear which
    const fields = [].concat(hits[0]), first = fields[0];
    if (fields.some((i) => i.value) || (form !== undefined && first.form !== form)) return null;
    if (fields.some((i) => RECOVERY.test(plain(names(i) + " " + labels(i))))) return null;
    // a password beside it only as part of a sign-in: with the user name in
    // the same form, and not one to change or confirm something
    const pw = all.filter((i) => i.type === "password");
    const OTHER = /(^| )(new|confirm|repeat|current|old|existing|neu|aktuell|bestatig|wiederhol|alt|nov|trenutn|stara|potvrd|ponov|nouveau|actuel|nuev|actual|nuov|attual|nieuw|huidig|now|obecn|нов|текущ|стар|повтор)/;
    const user = text.some((i) => i.form === first.form && !fields.includes(i) && !codeWord(i) && !OTHER.test(plain(names(i) + " " + labels(i))));
    if (pw.length > 1 || pw.some((p) => p.form !== first.form || !user || complete(p).includes("new-password") || OTHER.test(plain(names(p) + " " + labels(p))))) return null;
    if (NOT_PATH.test(location.pathname) || document.querySelector('[autocomplete*="cc-"]')) return null;
    const near = around(fields), words = near.words + " . " + plain(names(first));
    if (near.mail || (near.named && !user) || NOT.some((re) => re.test(words))) return null;
    // and a positive sign: the page speaks of signing in, or it is where the
    // sign-in goes on and the field says itself what it is
    if (!(SIGN_IN.test(words) || SIGN_IN_PATH.test(location.pathname) || (after && fields.some(asks)) || (after && pw.length === 1 && user))) return null;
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

  return { visible, usable, textual, sureCode, codeWord, userField, clearCode, putCode, setValue };
})();
