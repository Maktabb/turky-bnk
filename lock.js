// فك التشفير يتم داخل المتصفح: PBKDF2-SHA256 ثم AES-256-GCM
(() => {
  const $ = id => document.getElementById(id), te = new TextEncoder(), td = new TextDecoder(), S = crypto.subtle;
  const un = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const key = () => get('key.json').then(r => r.json());
  const get = async u => { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw Error('net ' + r.status); return r; };
  let aes, mac, kp = key(); kp.catch(() => {});
  async function open(raw) {
    const h = await S.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
    const p = i => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode(i) });
    aes = await S.deriveKey(p('data'), h, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    mac = await S.deriveKey(p('name'), h, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  }
  async function file(name) {
    const n = [...new Uint8Array(await S.sign('HMAC', mac, te.encode(name)))].slice(0, 16).map(b => b.toString(16).padStart(2, '0')).join('');
    const r = await fetch('d/' + n + '.bin'); if (!r.ok) throw Error('net ' + r.status);
    const b = new Uint8Array(await r.arrayBuffer());
    const c = new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: te.encode(name) }, aes, b.subarray(12)));
    const len = new DataView(c.buffer).getUint32(0);
    return new Response(new Blob([c.subarray(4, 4 + len)]).stream().pipeThrough(new DecompressionStream('gzip')));
  }
  $('lock').addEventListener('submit', async e => {
    e.preventDefault(); const b = $('go'), m = $('msg'); b.disabled = true; m.textContent = '';
    try {
      const k = await kp.catch(() => kp = key());
      const base = await S.importKey('raw', te.encode($('pw').value.normalize('NFKC').trim()), 'PBKDF2', false, ['deriveKey']);
      const kek = await S.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: un(k.salt), iterations: k.iter }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      let raw; try { raw = await S.decrypt({ name: 'AES-GCM', iv: un(k.iv) }, kek, un(k.key)); } catch { throw Error('pw'); }
      await open(raw); new Uint8Array(raw).fill(0);
      const [app, font] = await Promise.all([file('app').then(r => r.json()), file('font').then(r => r.arrayBuffer())]);
      const f = new FontFace('Mohammad Bold Page', font, { weight: '100 900' }); await f.load().then(() => document.fonts.add(f)).catch(() => {});
      window.vault = file; window.ping = () => fetch('key.json', { method: 'HEAD', cache: 'no-store', signal: AbortSignal.timeout(9000) }); $('ls').textContent = app.css; document.title = app.title; document.body.className = 'home'; document.body.innerHTML = app.html;
      const s = document.createElement('script'); s.src = URL.createObjectURL(new Blob([app.js], { type: 'text/javascript' })); document.body.append(s);
    } catch (x) {
      m.textContent = x.message === 'pw' ? 'كلمة السر غير صحيحة.' : 'تعذّر الفتح. تأكد من الاتصال ومن تحديث المتصفح.'; b.disabled = false; $('pw').select();
    }
  });
})();
