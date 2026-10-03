// Original synthetic scanner fixture. Read-only data; do not build or execute.
// No deployed credential, private key, or generated key body is included.
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;

class FactoryConfiguration {
    private static final String AES_ALGORITHM = "AES";
    private static final String WEAK_MAC = "HmacMD5";
    private static String selectedAlgorithm() { return AES_ALGORITHM; }
    private static int requestedBits() { return 256; }

    Object configuredAES() throws Exception {
        final KeyGenerator aesGenerator = KeyGenerator.getInstance(selectedAlgorithm());
        aesGenerator.init(requestedBits());
        return aesGenerator.generateKey();
    }

    Object obsoleteMAC() throws Exception {
        return Mac.getInstance(WEAK_MAC);
    }

    Object obsoleteKeyFactory() throws Exception {
        return KeyGenerator.getInstance("DES");
    }

    Object computedSize(int macLengthInBytes) throws Exception {
        final KeyGenerator hashGenerator = KeyGenerator.getInstance("HmacSHA512");
        hashGenerator.init(macLengthInBytes * 8);
        return hashGenerator.generateKey();
    }

    Object dynamicAlgorithm(String algorithm) throws Exception {
        return Mac.getInstance(algorithm);
    }
}
