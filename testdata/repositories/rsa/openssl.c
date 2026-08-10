#include <openssl/evp.h>

EVP_PKEY_CTX *rsa_context(void) {
  return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
