# Java set, second attempt (22 Dec 2026)

Not blind: the scanner was improved after the first attempt showed its gaps. The first attempt is the fair number for unseen programs.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| aws-java-sdk-core-1.12.780 | 4 | 4 | 0 | 0 |
| commons-io-2.18.0 | 1 | 1 | 0 | 0 |
| commons-lang3-3.17.0 | 0 | 0 | 0 | 0 |
| google-auth-library-oauth2-http-1.30.1 | 5 | 5 | 0 | 0 |
| gson-2.11.0 | 0 | 0 | 0 | 0 |
| h2-2.3.232 | 14 | 4 | 10 | 0 |
| hsqldb-2.7.4 | 1 | 0 | 1 | 0 |
| jackson-databind-2.18.2 | 0 | 0 | 0 | 0 |
| jasypt-1.9.3 | 6 | 6 | 0 | 0 |
| jetty-util-12.0.16 | 2 | 2 | 0 | 0 |
| kafka-clients-3.9.0 | 7 | 7 | 0 | 0 |
| liquibase-core-4.30.0 | 1 | 1 | 0 | 0 |
| log4j-core-2.24.3 | 1 | 1 | 0 | 0 |
| mongodb-driver-core-5.2.1 | 7 | 7 | 0 | 0 |
| mssql-jdbc-12.8.1.jre11 | 13 | 13 | 0 | 0 |
| mysql-connector-j-9.1.0 | 9 | 9 | 0 | 0 |
| netty-handler-4.1.116.Final | 7 | 7 | 0 | 0 |
| pdfbox-3.0.3 | 8 | 7 | 1 | 0 |
| poi-5.3.0 | 30 | 30 | 0 | 1 |
| postgresql-42.7.4 | 16 | 7 | 9 | 0 |
| quartz-2.5.0 | 0 | 0 | 0 | 0 |
| shiro-core-2.0.2 | 0 | 0 | 0 | 0 |
| slf4j-api-2.0.16 | 0 | 0 | 0 | 0 |
| snakeyaml-2.3 | 0 | 0 | 0 | 0 |
| spring-core-6.2.1 | 1 | 1 | 0 | 0 |
| spring-security-crypto-6.4.2 | 14 | 12 | 2 | 1 |
| tomcat-embed-core-10.1.34 | 18 | 17 | 1 | 0 |
| zookeeper-3.9.3 | 4 | 4 | 0 | 0 |
| jsch-0.2.21 | 52 | 51 | 1 | 0 |
| guava-33.4.0-jre | 10 | 9 | 1 | 0 |
| commons-codec-1.17.1 | 21 | 19 | 2 | 1 |
| httpclient5-5.4.1 | 6 | 4 | 2 | 0 |

java: 32 programs. Found 228 of 258 (88.4%). 13 misses are algorithms the program wrote itself. 3 false alarms, so 98.7% of what it reported was right. 7 of 7 programs without cryptography stayed clean.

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

org.apache.pdfbox:pdfbox:3.0.3
  missed RC4 (own): RC4Cipher.java

org.apache.poi:poi:5.3.0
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

org.springframework.security:spring-security-crypto:6.4.2
  missed MD5: PasswordEncoderFactories.java:78
  missed MD4 (own): Md4.java
  extra  Blowfish: shipped org.springframework.security.crypto.bcrypt.BCrypt.<clinit> Blowfish P-array

org.apache.tomcat.embed:tomcat-embed-core:10.1.34
  missed SHA-512: RealmBase.java:1414

com.github.mwiede:jsch:0.2.21
  missed SNTRUP761: SNTRUP761.java:47

com.google.guava:guava:33.4.0-jre
  missed SipHash (own): SipHashFunction.java

commons-codec:commons-codec:1.17.1
  missed DES (own): UnixCrypt.java
  missed BLAKE3 (own): Blake3.java
  extra  HMAC: shipped org.apache.commons.codec.digest.HmacUtils.hmacHex HmacUtils.hmac

org.apache.httpcomponents.client5:httpclient5:5.4.1
  missed MD4 (own): NTLMEngineImpl.java:1841
  missed HmacMD5 (own): NTLMEngineImpl.java:2005
