# Final blind test (22 Dec 2026)

19 programs the scanner had never seen. It was frozen at commit c553eda, the keys were committed at 31a9099, and this is
the first and only run. **Overall: found 39 of 45 (86.7%), 2 false alarms, 8 of 9 programs without cryptography stayed clean.**

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| minio-8.5.17 | 3 | 3 | 0 | 0 |
| commons-compress-1.27.1 | 2 | 2 | 0 | 0 |
| zip4j-2.11.5 | 4 | 2 | 2 | 0 |
| java-jwt-4.5.0 | 9 | 9 | 0 | 0 |
| mariadb-java-client-3.5.2 | 7 | 7 | 0 | 0 |
| okhttp-4.12.0 | 0 | 0 | 0 | 0 |
| HikariCP-6.2.1 | 0 | 0 | 0 | 0 |
| joda-time-2.13.0 | 0 | 0 | 0 | 0 |

java-fresh: 8 programs. Found 23 of 25 (92.0%). 2 misses are algorithms the program wrote itself. 0 false alarms, so 100.0% of what it reported was right. 3 of 3 programs without cryptography stayed clean.

net.lingala.zip4j:zip4j:2.11.5
  missed PBKDF2 (own): PBKDF2Engine.java
  missed ZipCrypto (own): ZipCryptoEngine.java

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| stripe.net.53.3.0 | 2 | 2 | 0 | 0 |
| jwt.13.0.0 | 8 | 5 | 3 | 0 |
| fluentftp.55.1.0 | 4 | 4 | 0 | 0 |
| hangfire.core.1.8.25 | 0 | 0 | 0 | 0 |
| mqttnet.5.2.0.1603 | 0 | 0 | 0 | 0 |
| humanizer.core.3.0.10 | 0 | 0 | 0 | 2 |

dotnet-fresh: 6 programs. Found 11 of 14 (78.6%). 0 misses are algorithms the program wrote itself. 2 false alarms, so 84.6% of what it reported was right. 2 of 3 programs without cryptography stayed clean.

jwt:13.0.0
  missed SHA-256: ES256Algorithm.cs:47
  missed SHA-384: ES384Algorithm.cs:47
  missed SHA-512: ES512Algorithm.cs:47

humanizer.core:3.0.10
  extra  SHA-256: used Polyfills.SHA256Polyfill.HashData SHA256.Create
  extra  SHA-512: used Polyfills.Polyfill.HashData SHA512.Create

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| uuid_utils-1.3.0-cp310-abi3-win_amd64 | 3 | 3 | 0 | 0 |
| scrypt-0.9.4-cp313-cp313-win_amd64 | 3 | 2 | 1 | 0 |
| safetensors-0.8.0-cp310-abi3-win_amd64 | 0 | 0 | 0 | 0 |
| msgpack-1.2.4-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| rpds_py-2026.9.1-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |

native-fresh: 5 programs. Found 5 of 6 (83.3%). 0 misses are algorithms the program wrote itself. 0 false alarms, so 100.0% of what it reported was right. 3 of 3 programs without cryptography stayed clean.

scrypt-0.9.4-cp313-cp313-win_amd64.whl
  missed scrypt: lib/crypto/crypto_scrypt.c

