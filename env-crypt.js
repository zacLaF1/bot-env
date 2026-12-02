// Chiffre / déchiffre un fichier .env avec un mot de passe (AES-256-GCM + scrypt). Aucun paquet requis.
//   node env-crypt.js enc .env .env.enc      (chiffrer)
//   node env-crypt.js dec .env.enc .env      (déchiffrer)
const fs = require('fs'), crypto = require('crypto'), readline = require('readline');
const [mode, src, dst] = process.argv.slice(2);
if (!['enc', 'dec'].includes(mode) || !src || !dst) { console.log('Usage : node env-crypt.js enc|dec <entree> <sortie>'); process.exit(1); }

function ask(question) {
  return new Promise(resolve => {
    if (process.env.BASIC_ENV_PASS) return resolve(process.env.BASIC_ENV_PASS); // pour les tests automatiques seulement
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.includes(question)) process.stdout.write(s); }; // on n'affiche pas ce qui est tapé
    rl.question(question, a => { rl.close(); process.stdout.write('\n'); resolve(a); });
  });
}
const key = (pass, salt) => crypto.scryptSync(pass, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });

(async () => {
  if (!fs.existsSync(src)) { console.log('Fichier introuvable :', src); process.exit(1); }
  if (mode === 'enc') {
    const p1 = await ask('Choisis un mot de passe de chiffrement (12 caracteres minimum) : ');
    if (p1.length < 12) { console.log('Trop court : 12 caracteres minimum.'); process.exit(1); }
    const p2 = await ask('Retape-le : ');
    if (p1 !== p2) { console.log('Les deux mots de passe ne sont pas pareils.'); process.exit(1); }
    const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key(p1, salt), iv);
    const data = Buffer.concat([c.update(fs.readFileSync(src)), c.final()]);
    const out = { v: 1, salt: salt.toString('base64'), iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64') };
    fs.writeFileSync(dst, JSON.stringify(out));
    console.log('OK : fichier chiffre ->', dst, '\nGarde ton mot de passe : sans lui, le fichier est impossible a rouvrir.');
  } else {
    let j; try { j = JSON.parse(fs.readFileSync(src, 'utf8')); } catch { console.log('Fichier chiffre invalide.'); process.exit(1); }
    const pass = await ask('Mot de passe de chiffrement : ');
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', key(pass, Buffer.from(j.salt, 'base64')), Buffer.from(j.iv, 'base64'));
      d.setAuthTag(Buffer.from(j.tag, 'base64'));
      fs.writeFileSync(dst, Buffer.concat([d.update(Buffer.from(j.data, 'base64')), d.final()]));
      console.log('OK : .env dechiffre.');
    } catch { console.log('Mauvais mot de passe (ou fichier abime).'); process.exit(1); }
  }
})();
