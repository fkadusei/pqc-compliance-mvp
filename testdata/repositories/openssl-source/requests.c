#include <openssl/rsa.h>
#include <openssl/evp.h>
RSA *allocate(void) { return RSA_new(); }
int legacy(RSA *rsa, BIGNUM *e) { return RSA_generate_key_ex(rsa, 1024, e, NULL); }
EVP_PKEY *modern(void) { return EVP_RSA_gen(3072); }
EVP_PKEY_CTX *context(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); }
EVP_PKEY_CTX *named(void) { return EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL); }
int configure(EVP_PKEY_CTX *ctx) { return EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096); }
void two_allocations(void) { RSA_new(); RSA_new(); }
