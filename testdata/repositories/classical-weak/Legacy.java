import javax.crypto.Cipher;

final class Legacy {
    Cipher ecb() throws Exception {
        return Cipher.getInstance("AES/ECB/NoPadding");
    }
}
