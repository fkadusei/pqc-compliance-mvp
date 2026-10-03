// Synthetic source-only fixtures, not executable recommendations or real keys.
using System.Security.Cryptography;
class Construction
{
    void Examples(byte[] key, byte[] password, byte[] salt, byte[] data, int rounds)
    {
        RSA.Create();
        RSA.Create(1024);
        RSA.Create(3072);
        Aes.Create();
        new AesGcm(key, 16);
        new AesGcm(key, 8);
        new Rfc2898DeriveBytes(password, salt, 999, HashAlgorithmName.SHA256);
        new Rfc2898DeriveBytes(password, salt, rounds, HashAlgorithmName.SHA512);
        using var signer = RSA.Create(1024); signer.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
        new AesGcm(key, 16); new AesGcm(key, 12);
    }
}
