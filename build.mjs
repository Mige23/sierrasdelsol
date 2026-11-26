import {readFileSync,writeFileSync} from 'node:fs';
const login=readFileSync(new URL('../private/login.html',import.meta.url),'utf8');
const admin=readFileSync(new URL('../private/admin.html',import.meta.url),'utf8');
writeFileSync(new URL('../lib/pages.mjs',import.meta.url),`export const login=${JSON.stringify(login)};\nexport const admin=${JSON.stringify(admin)};\n`);
