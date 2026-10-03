// Synthetic source-only examples. Never executed; no real credentials or keys.
using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

class Derivation
{
    void Examples(byte[] password, byte[] salt, string text, int configuredRounds)
    {
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 999, HashAlgorithmName.SHA256, 32);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 100000, HashAlgorithmName.SHA512, 64);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, configuredRounds, HashAlgorithmName.SHA256, 32);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 0, HashAlgorithmName.SHA256, 32);
        KeyDerivation.Pbkdf2(text, salt, KeyDerivationPrf.HMACSHA256, 10000, 32);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 999, HashAlgorithmName.SHA256, 32); Rfc2898DeriveBytes.Pbkdf2(password, salt, 999, HashAlgorithmName.SHA256, 32);
    }
}
