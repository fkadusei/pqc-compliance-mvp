using System.Security.Cryptography;

public static class CipherFactory {
    public static AesGcm Create(byte[] key) {
        return new AesGcm(key);
    }
}
