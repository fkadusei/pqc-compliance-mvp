using System.Security.Cryptography;

class Unknown
{
    private readonly HMAC mac;
    Unknown(HMAC injected) { mac = injected; }
    byte[] Field(byte[] data)
    {
        return this.mac.ComputeHash(data);
    }
}
