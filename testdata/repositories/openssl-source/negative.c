#include <openssl/rsa.h>
#define RSA_new() fake_allocation()
RSA *example(void) { return RSA_new(); }
const char *documentation = "RSA_generate_key_ex(rsa, 512, e, NULL)";
// EVP_RSA_gen(512);
