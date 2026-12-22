# .NET set, first attempt (22 Dec 2026)

The answer key was committed before this run (commit 83e3fab). Nothing was tuned to these programs.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| bcrypt.net-next.4.2.1 | 4 | 4 | 0 | 1 |
| closedxml.0.105.1 | 1 | 0 | 1 | 0 |
| csvhelper.34.1.0 | 0 | 0 | 0 | 0 |
| dapper.2.1.100 | 0 | 0 | 0 | 0 |
| litedb.5.0.21 | 3 | 0 | 3 | 0 |
| mailkit.5.2.0 | 11 | 9 | 2 | 0 |
| mimekit.core.5.2.0 | 2 | 2 | 0 | 0 |
| mongodb.driver.3.14.2 | 7 | 0 | 7 | 0 |
| mysqlconnector.3.0.0 | 3 | 3 | 0 | 0 |
| newtonsoft.json.13.0.4 | 0 | 0 | 0 | 0 |
| nlog.6.2.2 | 0 | 0 | 0 | 0 |
| npgsql.11.0.0 | 9 | 0 | 9 | 0 |
| otp.net.1.4.1 | 3 | 3 | 0 | 0 |
| pdfsharp.6.5.1 | 7 | 6 | 1 | 0 |
| polly.core.8.9.1 | 0 | 0 | 0 | 0 |
| rabbitmq.client.7.3.1 | 0 | 0 | 0 | 0 |
| restsharp.114.1.0 | 4 | 4 | 0 | 0 |
| serilog.4.4.2 | 0 | 0 | 0 | 0 |
| sharpziplib.1.4.2 | 4 | 2 | 2 | 1 |
| ssh.net.2026.0.1 | 23 | 0 | 23 | 0 |
| stackexchange.redis.3.6.0 | 1 | 1 | 0 | 1 |

dotnet: 21 programs. Found 34 of 82 (41.5%). 5 misses are algorithms the program wrote itself. 3 false alarms, so 91.9% of what it reported was right. 7 of 7 programs without cryptography stayed clean.

bcrypt.net-next:4.2.1
  extra  Blowfish: built-in file position 0x4f70 Blowfish P-array

closedxml:0.105.1
  missed SHA-512: CryptographicAlgorithms.cs:123

litedb:5.0.21
  missed AES: AesStream.cs:89
  missed PBKDF2WithHmacSHA1: AesStream.cs:93 (SHA-1 is the documented default)
  missed SHA-1: AesEncryption.cs:73

mailkit:5.2.0
  missed RC4 (own): RC4.cs
  missed PBKDF2 (own): SaslMechanismScramBase.cs:228

mongodb.driver:3.14.2
  missed MD5: AuthenticationHelper.cs:125
  missed SHA-1: ScramSha1Algorithm.cs:25
  missed SHA-256: ScramSha256Algorithm.cs:28
  missed HmacSHA1: ScramSha1Algorithm.cs:45
  missed HmacSHA256: ScramSha256Algorithm.cs:82
  missed PBKDF2WithHmacSHA1: ScramSha1Algorithm.cs:35
  missed PBKDF2WithHmacSHA256: ScramSha256Algorithm.cs:67

npgsql:11.0.0
  missed MD5: NpgsqlConnector.Auth.cs:302
  missed SHA-256: NpgsqlConnector.Auth.cs:166
  missed SHA-384: NpgsqlConnector.Auth.cs:238
  missed SHA-512: NpgsqlConnector.Auth.cs:239
  missed SHA3-256: NpgsqlConnector.Auth.cs:240
  missed SHA3-384: NpgsqlConnector.Auth.cs:241
  missed SHA3-512: NpgsqlConnector.Auth.cs:242
  missed HmacSHA256: NpgsqlConnector.Auth.cs:284
  missed PBKDF2WithHmacSHA256: NpgsqlConnector.Auth.cs:275

pdfsharp:6.5.1
  missed RC4 (own): RC4.cs:10

sharpziplib:1.4.2
  missed HmacSHA1: ZipAESTransform.cs:68
  missed ZipCrypto (own): PkzipClassic.cs:12
  extra  SHA-1: used ICSharpCode.SharpZipLib.Encryption.ZipAESTransform..ctor IncrementalHash.CreateHMAC("SHA1")

ssh.net:2026.0.1
  missed AES: AesCipher.BclImpl.cs:25
  missed 3DES: TripleDesCipher.BclImpl.cs:23
  missed ChaCha20: ChaCha20Poly1305Cipher.cs:67
  missed Poly1305: ChaCha20Poly1305Cipher.cs:75
  missed MD5: HostKeyEventArgs.cs:107
  missed SHA-1: PrivateKeyFile.PuTTY.cs:101
  missed SHA-256: HostKeyEventArgs.cs:109
  missed SHA-384: KeyExchangeECDH384.cs:62
  missed SHA-512: KeyExchangeECDH521.cs:62
  missed HmacSHA1: ConnectionInfo.cs:397
  missed HmacSHA256: ConnectionInfo.cs:395
  missed HmacSHA512: ConnectionInfo.cs:396
  missed RSA: RsaKey.cs:152
  missed ECDSA: EcdsaKey.BclImpl.cs:33
  missed ECDH: KeyExchangeECDH.BouncyCastleImpl.cs:20
  missed EC: KeyExchangeECDH.BouncyCastleImpl.cs:25
  missed DH: KeyExchangeDiffieHellman.cs:89
  missed X25519: KeyExchangeECCurve25519.BouncyCastleImpl.cs:21
  missed Ed25519: ED25519DigitalSignature.cs:40
  missed ML-KEM: KeyExchangeMLKem768X25519Sha256.cs:45
  missed SNTRUP761: KeyExchangeSNtruP761X25519Sha512.cs:44
  missed Argon2: PrivateKeyFile.PuTTY.cs:222
  missed bcrypt (own): BCrypt.cs

stackexchange.redis:3.6.0
  extra  SHA-1: used StackExchange.Redis.RedisServer+ScriptHash.Hash SHA1.Create

## What went wrong

Five packages came back empty. The scanner closed an archive while its workers were still reading from it, so whole
files were skipped at random. The report listed them under "NOT READ", but a normal package must not end up there.

With only that bug fixed and nothing else changed, the same code finds 76 of 83 (91.6%) with 4 false alarms. The key has
83 answers here instead of 82, because one missing answer was added afterwards. See "corrected" in key-dotnet.txt.
