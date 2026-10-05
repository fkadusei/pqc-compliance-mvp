const jwt = require('jsonwebtoken');
const jws = require('jws');

// Original source fixture; scan it without loading dependencies or executing it.
function requests(payload, key, token, header, selector, options) {
  jwt.sign(payload, key, { algorithm: 'RS256' });
  jwt.verify(token, key, { algorithms: ['ES256'] });
  jws.sign({ header: { alg: 'HS256' }, payload, secret: key });
  jws.verify(token, 'PS384', key);
  jws.createSign({ header: { alg: 'ES256' }, privateKey: key });
  jws.createVerify({ algorithm: 'RS512', publicKey: key });
  jwt.sign(payload, key, { algorithm: 'RS256', header: { alg: 'HS384' } });
  jwt.sign(payload, key, { algorithm: 'RS256', header });
  jws.sign({ header: { alg: 'none' }, payload });
  jws.sign({ header: { alg: selector }, payload, secret: key });
  jwt.sign(payload, key, { algorithm: 'ES256', ...options });
  jws.sign({ header: { alg: 'RS256', alg: 'HS256' }, secret: key });
  jws.verify(token, 'RS256', key); jws.verify(token, 'ES256', key);
  jws.verify(token, 'RS256');
  jwt.sign(payload, key);
  jws.createVerify();
  jwt.sign(payload, key, { algorithm: 'none' });
}
