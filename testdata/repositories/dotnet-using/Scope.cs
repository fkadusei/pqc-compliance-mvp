namespace ImportedHere
{
    using System.Security.Cryptography;
}

namespace NotImportedHere
{
    class UnresolvedScope
    {
        static void Observe(byte[] data)
        {
            SHA256.HashData(data);
        }
    }
}
