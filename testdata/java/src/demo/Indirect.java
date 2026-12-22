package demo;

import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.Mac;

/** Algorithm names that take a detour before they reach the call. */
class Indirect {
    private final String algorithm;
    private static String macName = "HmacSHA1";

    Indirect(String algorithm) {
        this.algorithm = algorithm;
    }

    static Indirect strong() {
        return new Indirect("SHA-384");
    }

    MessageDigest fromConstructor() throws Exception {
        return MessageDigest.getInstance(algorithm);
    }

    static MessageDigest helper(String name) throws Exception {
        return MessageDigest.getInstance(name);
    }

    static byte[] callsHelper(byte[] in) throws Exception {
        return helper("SHA-512").digest(in);
    }

    Mac fromField() throws Exception {
        return Mac.getInstance(macName);
    }

    Signature eitherOr(boolean legacy) throws Exception {
        return Signature.getInstance(legacy ? "SHA1withRSA" : "SHA256withECDSA");
    }

    Cipher joined(String mode) throws Exception {
        return Cipher.getInstance("Blowfish/" + mode + "/PKCS5Padding");
    }

    Cipher configured() throws Exception {
        return Cipher.getInstance(System.getProperty("demo.cipher", "AES/CTR/NoPadding"));
    }

    Cipher unknown() throws Exception {
        return Cipher.getInstance(System.getenv("DEMO_CIPHER"));
    }
}
