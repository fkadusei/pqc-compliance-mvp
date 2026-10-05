global using S = global::System.Security.Cryptography.SHA256;
global using R = global::System.Security.Cryptography.RSA;
global using M = global::System.Security.Cryptography.HMACMD5;

namespace Demonstration;

class GlobalDeclarations
{
    static void Observe(byte[] data, byte[] key)
    {
        S.HashData(data);
        R.Create(1024);
        new M(key);
    }
}
