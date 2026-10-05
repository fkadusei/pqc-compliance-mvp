using System.Security.Cryptography;

class Service
{
    private readonly HMACSHA256 mac = new HMACSHA256(key);
    private readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();
    byte[] NullableLocal(byte[] data)
    {
        HMAC? local = Build();
        return local.ComputeHash(data);
    }
    byte[] Conditional(HMAC? candidate, byte[] data)
    {
        return candidate?.ComputeHash(data);
    }
    byte[] Field(byte[] data)
    {
        return this.mac.ComputeHash(data);
    }
    void Random(byte[] data)
    {
        rng.GetBytes(data);
    }
}
