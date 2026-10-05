#include <openssl/rsa.h>
RSA *allocate_cpp() { return RSA_new(); }
int keygen_cpp(RSA *rsa, BIGNUM *e) { return RSA_generate_key_ex(rsa, 3072, e, nullptr); }
