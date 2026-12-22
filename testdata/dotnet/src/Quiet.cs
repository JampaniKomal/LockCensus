using System;

namespace Demo;

/// <summary>Mentions algorithm names but never uses cryptography.</summary>
public static class Quiet
{
    public static string Describe(int n) => n switch { 0 => "MD5", 1 => "AES", _ => "RSA" };

    public static void Print() => Console.WriteLine("SHA1");
}
