using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace Demo;

/// <summary>Algorithms chosen by class or by a constant.</summary>
public class Direct
{
    public void Ciphers()
    {
        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.Mode = CipherMode.ECB;
        using var old = new TripleDESCryptoServiceProvider();
        using var gcm = new AesGcm(new byte[32], 16);
    }

    public byte[] Hashes(byte[] data)
    {
        using var md5 = MD5.Create();
        md5.ComputeHash(data);
        using var mac = new HMACSHA256(data);
        return SHA512.HashData(data);
    }

    public byte[] Signatures(byte[] data)
    {
        using var rsa = RSA.Create(1024);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        ec.SignData(data, HashAlgorithmName.SHA384);
        rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
        return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public void Passwords(string password, byte[] salt)
    {
        new Rfc2898DeriveBytes(password, salt, 1000);
        new Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256);
    }

    public void OldTls() => ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls12;

    public async Task<byte[]> InAsync(byte[] data)
    {
        await Task.Delay(1);
        return SHA1.HashData(data);
    }

    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    public static extern int BCryptOpenAlgorithmProvider(out nint handle, string id, string implementation, int flags);
}
