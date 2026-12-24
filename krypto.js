// AES-256-GCM, Schlüssel per PBKDF2 aus dem Familiencode.
// liste.bin = Salt (16) + IV (12) + Daten; Fotos = IV (12) + Daten
const Krypto = {
  norm: c => (c || '').toLowerCase().replace(/[^a-z0-9]/g, ''),
  neuerCode() {
    const z = 'abcdefghjkmnpqrstuvwxyz23456789', aus = [];
    while (aus.length < 12) {
      const b = crypto.getRandomValues(new Uint8Array(1))[0];
      if (b < 248) aus.push(z[b % 31]);
    }
    return aus.join('').match(/.{4}/g).join('-');
  },
  async schluessel(code, salt) {
    const roh = await crypto.subtle.importKey('raw', new TextEncoder().encode(Krypto.norm(code)), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000}, roh,
      {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  },
  async zu(key, daten) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, daten));
    const aus = new Uint8Array(12 + ct.length);
    aus.set(iv); aus.set(ct, 12);
    return aus;
  },
  auf: (key, b) => crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(0, 12)}, key, b.slice(12)),
  async listeZu(key, salt, liste) {
    const c = await Krypto.zu(key, new TextEncoder().encode(JSON.stringify(liste)));
    const aus = new Uint8Array(16 + c.length);
    aus.set(salt); aus.set(c, 16);
    return aus;
  },
  listeAuf: async (key, b) => JSON.parse(new TextDecoder().decode(await Krypto.auf(key, b.slice(16))))
};
