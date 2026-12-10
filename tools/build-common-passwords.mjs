// Builds common-passwords.txt for ASVS 6.2.4.
// Source: SecLists xato-net top 1,000,000 passwords, most common first.
// Keeps only passwords that pass our 15-character minimum, lower-cased, without duplicates.
import { writeFileSync } from 'node:fs';

const source = 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/'
  + 'Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt';

const response = await fetch(source);
if (!response.ok) throw new Error(`Download failed: HTTP ${response.status}`);

const passwords = new Set();
for (const line of (await response.text()).split(/\r?\n/)) {
  const password = line.normalize('NFC').toLowerCase();
  if ([...password].length >= 15) passwords.add(password);
}

writeFileSync(new URL('../common-passwords.txt', import.meta.url), [...passwords].join('\n') + '\n');
console.log(`Wrote ${passwords.size} passwords to common-passwords.txt`);