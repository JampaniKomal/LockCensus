# Java set, first attempt (22 Dec 2026)

The answer key was committed before this run (commit 9b65dbc). Nothing was tuned to these programs.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| aws-java-sdk-core-1.12.780 | 4 | 2 | 2 | 0 |
| commons-io-2.18.0 | 1 | 1 | 0 | 0 |
| commons-lang3-3.17.0 | 0 | 0 | 0 | 0 |
| google-auth-library-oauth2-http-1.30.1 | 5 | 5 | 0 | 0 |
| gson-2.11.0 | 0 | 0 | 0 | 0 |
| h2-2.3.232 | 14 | 4 | 10 | 0 |
| hsqldb-2.7.4 | 1 | 0 | 1 | 0 |
| jackson-databind-2.18.2 | 0 | 0 | 0 | 0 |
| jasypt-1.9.3 | 6 | 4 | 2 | 0 |
| jetty-util-12.0.16 | 2 | 1 | 1 | 0 |
| kafka-clients-3.9.0 | 7 | 4 | 3 | 0 |
| liquibase-core-4.30.0 | 1 | 1 | 0 | 0 |
| log4j-core-2.24.3 | 1 | 1 | 0 | 0 |
| mongodb-driver-core-5.2.1 | 7 | 7 | 0 | 0 |
| mssql-jdbc-12.8.1.jre11 | 13 | 12 | 1 | 0 |
| mysql-connector-j-9.1.0 | 9 | 9 | 0 | 0 |
| netty-handler-4.1.116.Final | 7 | 7 | 0 | 0 |
| pdfbox-3.0.3 | 8 | 4 | 4 | 0 |
| poi-5.3.0 | 30 | 26 | 4 | 1 |
| postgresql-42.7.4 | 16 | 2 | 14 | 0 |
| quartz-2.5.0 | 0 | 0 | 0 | 0 |
| shiro-core-2.0.2 | 0 | 0 | 0 | 0 |
| slf4j-api-2.0.16 | 0 | 0 | 0 | 0 |
| snakeyaml-2.3 | 0 | 0 | 0 | 0 |
| spring-core-6.2.1 | 1 | 0 | 1 | 0 |
| spring-security-crypto-6.4.2 | 14 | 8 | 6 | 0 |
| tomcat-embed-core-10.1.34 | 18 | 10 | 8 | 0 |
| zookeeper-3.9.3 | 4 | 4 | 0 | 0 |
| jsch-0.2.21 | 52 | 39 | 13 | 0 |
| guava-33.4.0-jre | 10 | 4 | 6 | 0 |
| commons-codec-1.17.1 | 21 | 12 | 9 | 1 |
| httpclient5-5.4.1 | 6 | 4 | 2 | 0 |

java: 32 programs. Found 171 of 258 (66.3%). 15 misses are algorithms the program wrote itself. 2 false alarms, so 98.8% of what it reported was right. 7 of 7 programs without cryptography stayed clean.

com.amazonaws:aws-java-sdk-core:1.12.780
  missed HmacSHA1: SigningAlgorithm.java:24
  missed HmacSHA256: SigningAlgorithm.java:25

com.h2database:h2:2.3.232
  missed MD5: HashFunction.java:79
  missed SHA-224: HashFunction.java:81
  missed SHA-384: HashFunction.java:83
  missed SHA-512: HashFunction.java:84
  missed SHA3-224 (own): SHA3.java:43
  missed SHA3-256 (own): SHA3.java:52
  missed SHA3-384 (own): SHA3.java:61
  missed SHA3-512 (own): SHA3.java:70
  missed AES (own): AES.java
  missed XTEA (own): XTEA.java

org.hsqldb:hsqldb:2.7.4
  missed MD5: HsqlDatabaseProperties.java:398

org.jasypt:jasypt:1.9.3
  missed SHA-256: StrongPasswordEncryptor.java:69
  missed SHA-1: RFC2307SHAPasswordEncryptor.java:63

org.eclipse.jetty:jetty-util:12.0.16
  missed DES (own): UnixCrypt.java

org.apache.kafka:kafka-clients:3.9.0
  missed SHA-512: ScramMechanism.java:33
  missed HmacSHA256: ScramMechanism.java:32
  missed HmacSHA512: ScramMechanism.java:33

com.microsoft.sqlserver:mssql-jdbc:12.8.1.jre11
  missed MD4 (own): MD4.java

org.apache.pdfbox:pdfbox:3.0.3
  missed SHA-384: StandardSecurityHandler.java:81
  missed SHA-512: StandardSecurityHandler.java:81
  missed RC2: PublicKeySecurityHandler.java:474
  missed RC4 (own): RC4Cipher.java

org.apache.poi:poi:5.3.0
  missed RIPEMD-128: HashAlgorithm.java:33
  missed RIPEMD-256: HashAlgorithm.java:38
  missed HMac-RipeMD128: HashAlgorithm.java:33
  missed HMac-RipeMD256: HashAlgorithm.java:38
  extra  RSA: used org.apache.poi.poifs.crypt.agile.AgileDecryptor.hashInput new SecretKeySpec("RSA")

org.postgresql:postgresql:42.7.4
  missed SHA-1: bundled scram-common, ScramMechanism.java
  missed SHA-224: bundled scram-common, ScramMechanism.java
  missed SHA-384: bundled scram-common, ScramMechanism.java
  missed SHA-512: bundled scram-common, ScramMechanism.java
  missed HmacSHA1: bundled scram-common, ScramMechanism.java
  missed HmacSHA224: bundled scram-common, ScramMechanism.java
  missed HmacSHA256: bundled scram-common, ScramMechanism.java
  missed HmacSHA384: bundled scram-common, ScramMechanism.java
  missed HmacSHA512: bundled scram-common, ScramMechanism.java
  missed PBKDF2WithHmacSHA1: bundled scram-common, ScramMechanism.java
  missed PBKDF2WithHmacSHA224: bundled scram-common, ScramMechanism.java
  missed PBKDF2WithHmacSHA256: bundled scram-common, ScramMechanism.java
  missed PBKDF2WithHmacSHA384: bundled scram-common, ScramMechanism.java
  missed PBKDF2WithHmacSHA512: bundled scram-common, ScramMechanism.java

org.springframework:spring-core:6.2.1
  missed MD5: DigestUtils.java:38

org.springframework.security:spring-security-crypto:6.4.2
  missed RSA/ECB/OAEPPadding: RsaAlgorithm.java:25
  missed SHA-256: StandardPasswordEncoder.java:74
  missed MD5: PasswordEncoderFactories.java:78
  missed PBKDF2WithHmacSHA256: Pbkdf2PasswordEncoder.java:53
  missed PBKDF2WithHmacSHA512: Pbkdf2PasswordEncoder.java:243
  missed MD4 (own): Md4.java

org.apache.tomcat.embed:tomcat-embed-core:10.1.34
  missed SHA-512: RealmBase.java:1414
  missed SHA-512/256: DigestAuthenticator.java:754
  missed PBKDF2WithHmacSHA224: PEMFile.java:86
  missed PBKDF2WithHmacSHA256: PEMFile.java:88
  missed PBKDF2WithHmacSHA384: PEMFile.java:90
  missed PBKDF2WithHmacSHA512: PEMFile.java:92
  missed PBKDF2WithHmacSHA512/224: PEMFile.java:94
  missed PBKDF2WithHmacSHA512/256: PEMFile.java:96

com.github.mwiede:jsch:0.2.21
  missed HmacMD5: HMACMD5.java:33
  missed HmacSHA1: HMACSHA1.java:33
  missed HmacSHA224: HMACSHA224SSHCOM.java:33
  missed HmacSHA256: HMACSHA256.java:33
  missed HmacSHA384: HMACSHA384SSHCOM.java:33
  missed HmacSHA512: HMACSHA512.java:33
  missed PBKDF2WithHmacSHA224: PBKDF2HMACSHA224.java:32
  missed PBKDF2WithHmacSHA256: PBKDF2HMACSHA256.java:32
  missed PBKDF2WithHmacSHA384: PBKDF2HMACSHA384.java:32
  missed PBKDF2WithHmacSHA512: PBKDF2HMACSHA512.java:32
  missed PBKDF2WithHmacSHA512/224: PBKDF2HMACSHA512224.java:32
  missed PBKDF2WithHmacSHA512/256: PBKDF2HMACSHA512256.java:32
  missed SNTRUP761: SNTRUP761.java:47

com.google.guava:guava:33.4.0-jre
  missed MD5: Hashing.java:228
  missed SHA-1: Hashing.java:249
  missed SHA-256: Hashing.java:259
  missed SHA-384: Hashing.java:273
  missed SHA-512: Hashing.java:283
  missed SipHash (own): SipHashFunction.java

commons-codec:commons-codec:1.17.1
  missed SHA-224: MessageDigestAlgorithms.java:71
  missed HmacMD5: HmacAlgorithms.java:47
  missed HmacSHA1: HmacAlgorithms.java:55
  missed HmacSHA224: HmacAlgorithms.java:64
  missed HmacSHA256: HmacAlgorithms.java:72
  missed HmacSHA384: HmacAlgorithms.java:80
  missed HmacSHA512: HmacAlgorithms.java:88
  missed DES (own): UnixCrypt.java
  missed BLAKE3 (own): Blake3.java
  extra  HMAC: shipped org.apache.commons.codec.digest.HmacUtils.hmacHex HmacUtils.hmac

org.apache.httpcomponents.client5:httpclient5:5.4.1
  missed MD4 (own): NTLMEngineImpl.java:1841
  missed HmacMD5 (own): NTLMEngineImpl.java:2005
