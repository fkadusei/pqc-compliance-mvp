package sample

import (
    "crypto"
    "crypto/rsa"
)

func SignatureObservations() {
    rsa.SignPKCS1v15(reader, key, crypto.SHA256, digest)
    rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, signature)
    rsa.SignPSS(reader, key, crypto.SHA1, digest, nil)
    rsa.VerifyPSS(key, crypto.SHA1, digest, signature, nil)
    rsa.SignPKCS1v15(reader, key, crypto.MD5, digest)
    rsa.SignPSS(reader, key, crypto.SHA256, digest, &rsa.PSSOptions{Hash: crypto.MD5})
    rsa.VerifyPSS(key, crypto.SHA256, digest, signature, &rsa.PSSOptions{Hash: crypto.MD5})
    rsa.SignPKCS1v15(reader, key, 0, digest)
    rsa.VerifyPKCS1v15(key, 0, digest, signature)
    rsa.SignPSS(reader, key, crypto.SHA256, digest, unknownOptions)
    rsa.SignPSS(reader, key, unknownHash)
}
