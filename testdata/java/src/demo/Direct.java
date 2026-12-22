package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/** Algorithm names written straight into the call. */
class Direct {
    static final String TRANSFORM = "AES/GCM/NoPadding";

    void all(SSLSocket socket) throws Exception {
        Cipher.getInstance(TRANSFORM);
        Cipher.getInstance("DESede/CBC/PKCS5Padding", "SunJCE");
        MessageDigest.getInstance("MD5");
        Mac.getInstance("HmacSHA256");
        Signature.getInstance("SHA256withRSA");
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
        SSLContext.getInstance("TLSv1.2");
        socket.setEnabledProtocols(new String[] {"TLSv1.1", "TLSv1.3"});
        socket.setEnabledCipherSuites(new String[] {"TLS_RSA_WITH_AES_128_CBC_SHA"});
    }

    void sizes() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp384r1"));
    }

    Cipher ecbByDefault() throws Exception {
        return Cipher.getInstance("AES");
    }
}
