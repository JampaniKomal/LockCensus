using System;
using System.Security.Cryptography;

namespace Demo;

/// <summary>Algorithm names that take a detour before they reach the call.</summary>
public class Indirect
{
    private readonly string algorithm;
    private static string fallback = "SHA384";

    public Indirect(string algorithm) => this.algorithm = algorithm;

    public static Indirect Old() => new Indirect("MD5");

    public HashAlgorithm FromConstructor() => HashAlgorithm.Create(algorithm);

    public static HashAlgorithm Helper(string name) => HashAlgorithm.Create(name);

    public static HashAlgorithm CallsHelper() => Helper("SHA256");

    public object FromField() => CryptoConfig.CreateFromName(fallback);

    public SymmetricAlgorithm EitherOr(bool legacy) => SymmetricAlgorithm.Create(legacy ? "DES" : "AES");

    public object Unknown() => CryptoConfig.CreateFromName(Environment.GetEnvironmentVariable("DEMO_HASH"));
}
