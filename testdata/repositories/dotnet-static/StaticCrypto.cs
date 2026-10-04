// Synthetic source-only examples, never executed and not runtime qualification.
using System.Security.Cryptography;
class StaticCrypto
{
    void Examples(byte[] key, byte[] data, byte[] destination)
    {
        HMACMD5.HashData(key, data);
        HMACSHA1.HashData(key, data);
        HMACSHA256.HashData(key, data); HMACSHA512.HashData(key, data);
        HMACSHA3_256.HashData(key, data);
        HMACSHA3_384.HashData(key, data, destination);
        HMACSHA3_512.TryHashData(key, data, destination, out var written);
        SHA3_256.Create();
        SHA3_384.HashData(data);
        SHA3_512.TryHashData(data, destination, out var hashWritten);
        MD5.HashData(data);
        SHA1.HashData(data);
        HMACSHA256.HashData(key);
    }
}
