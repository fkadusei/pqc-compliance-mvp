import java.security.MessageDigest;
import javax.crypto.SecretKeyFactory;

// Original, source-only fixture. Never compile or execute scan targets.
class Factories {
    private static final String MODERN = "SHA-384";
    private static String legacy() { return "SHA"; }
    void observe(String dynamic, Object provider) throws Exception {
        MessageDigest.getInstance("SHA");
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("sha-256", provider);
        MessageDigest.getInstance(dynamic);
        MessageDigest.getInstance(MODERN);
        MessageDigest.getInstance(legacy());
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256", provider);
        SecretKeyFactory.getInstance(dynamic);
        SecretKeyFactory.getInstance("DES");
        SecretKeyFactory.getInstance("DESede");
        SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        MessageDigest.getInstance("SHA-256"); MessageDigest.getInstance("SHA-256");
        SecretKeyFactory.getInstance("PBEWithSHA1AndDESede");
        SecretKeyFactory.getInstance("AES");
        SecretKeyFactory.getInstance("ARCFOUR");
        SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_128");
    }
}
