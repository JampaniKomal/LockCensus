# .NET set, second attempt (22 Dec 2026)

Not blind: the scanner was improved after the first attempt showed its gaps. The first attempt is the fair number for unseen programs.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| bcrypt.net-next.4.2.1 | 4 | 4 | 0 | 0 |
| closedxml.0.105.1 | 1 | 1 | 0 | 0 |
| csvhelper.34.1.0 | 0 | 0 | 0 | 0 |
| dapper.2.1.100 | 0 | 0 | 0 | 0 |
| litedb.5.0.21 | 3 | 3 | 0 | 0 |
| mailkit.5.2.0 | 11 | 10 | 1 | 0 |
| mimekit.core.5.2.0 | 2 | 2 | 0 | 0 |
| mongodb.driver.3.14.2 | 7 | 7 | 0 | 0 |
| mysqlconnector.3.0.0 | 3 | 3 | 0 | 0 |
| newtonsoft.json.13.0.4 | 0 | 0 | 0 | 0 |
| nlog.6.2.2 | 0 | 0 | 0 | 0 |
| npgsql.11.0.0 | 9 | 9 | 0 | 0 |
| otp.net.1.4.1 | 3 | 3 | 0 | 0 |
| pdfsharp.6.5.1 | 7 | 6 | 1 | 0 |
| polly.core.8.9.1 | 0 | 0 | 0 | 0 |
| rabbitmq.client.7.3.1 | 0 | 0 | 0 | 0 |
| restsharp.114.1.0 | 4 | 4 | 0 | 0 |
| serilog.4.4.2 | 0 | 0 | 0 | 0 |
| sharpziplib.1.4.2 | 4 | 4 | 0 | 0 |
| ssh.net.2026.0.1 | 23 | 23 | 0 | 1 |
| stackexchange.redis.3.6.0 | 2 | 2 | 0 | 0 |

dotnet: 21 programs. Found 81 of 83 (97.6%). 2 misses are algorithms the program wrote itself. 1 false alarms, so 98.8% of what it reported was right. 7 of 7 programs without cryptography stayed clean.
took 1.388s

mailkit:5.2.0
  missed PBKDF2 (own): SaslMechanismScramBase.cs:228

pdfsharp:6.5.1
  missed RC4 (own): RC4.cs:10

ssh.net:2026.0.1
  extra  Curve25519: shipped Renci.SshNet.Security.KeyExchangeECCurve25519+BclImpl..ctor ECCurve.CreateFromFriendlyName("Curve25519")
