using System.Security.Cryptography;

class Service
{
    static byte[] Legacy(byte[] input) => MD5.HashData(input);
    static byte[] Modern(byte[] input) => SHA256.HashData(input);
}
