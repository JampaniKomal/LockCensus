// A tiny Windows program for the tests. It is never run. Build it with:
//   gcc -Os -s -nostdlib -e entry -o small.exe small.c -lbcrypt -ladvapi32
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

int entry(void) {
    BCRYPT_ALG_HANDLE cipher, curve;
    BCryptOpenAlgorithmProvider(&cipher, L"AES", NULL, 0);
    BCryptSetProperty(cipher, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", 32, 0);
    BCryptOpenAlgorithmProvider(&curve, L"ECDSA_P256", NULL, 0);
    HCRYPTPROV provider;
    HCRYPTHASH hash;
    CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CryptCreateHash(provider, CALG_MD5, 0, 0, &hash);
    return 0;
}
