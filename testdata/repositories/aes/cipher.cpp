#include <openssl/evp.h>

EVP_CIPHER *aes_gcm_cipher(void) {
  return EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
}
