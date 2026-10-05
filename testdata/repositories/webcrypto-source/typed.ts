import {webcrypto as wc} from 'node:crypto';
wc.subtle.encrypt('RSA-OAEP',publicKey,data);
const typed: SubtleCrypto = globalThis.crypto.subtle;
typed.sign({name:'HMAC'},key,data);
