package demo;

/** Mentions algorithm names but never uses cryptography. */
class Quiet {
    static String describe(int n) {
        switch (n) {
            case 0: return "MD5";
            case 1: return "AES/ECB/PKCS5Padding";
            default: return "RSA";
        }
    }

    static void print() {
        System.out.println("SHA-1");
        System.out.println(describe(2));
    }
}
