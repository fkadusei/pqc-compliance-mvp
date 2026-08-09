import javax.crypto.Cipher;

class Service {
    Cipher cipher() throws Exception {
        return Cipher.getInstance(
            "AES/GCM/NoPadding"
        );
    }
}
