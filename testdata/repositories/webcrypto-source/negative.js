const fake={subtle:{sign:()=>{}}};
fake.subtle.sign('HMAC',key,data);
const crypto={subtle:fake.subtle};
crypto.subtle.sign('HMAC',key,data);
const text="crypto.subtle.encrypt('RSA-OAEP',key,data)";
// crypto.subtle.decrypt('RSA-OAEP',key,data);
