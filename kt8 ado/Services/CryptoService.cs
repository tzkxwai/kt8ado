using System.Security.Cryptography;
using System.Text;

namespace kt8_ado.Services;

public sealed class CryptoService
{
    public (string keyBase64, string ivBase64) GenerateAesKey()
    {
        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.GenerateKey();
        aes.GenerateIV();
        return (Convert.ToBase64String(aes.Key), Convert.ToBase64String(aes.IV));
    }

    public string EncryptAesToBase64(string plainText, string keyBase64, string ivBase64)
    {
        var key = Convert.FromBase64String(keyBase64);
        var iv = Convert.FromBase64String(ivBase64);

        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = key;
        aes.IV = iv;

        using var encryptor = aes.CreateEncryptor();
        var input = Encoding.UTF8.GetBytes(plainText);
        var cipher = encryptor.TransformFinalBlock(input, 0, input.Length);
        return Convert.ToBase64String(cipher);
    }

    public string DecryptAesFromBase64(string cipherTextBase64, string keyBase64, string ivBase64)
    {
        var key = Convert.FromBase64String(keyBase64);
        var iv = Convert.FromBase64String(ivBase64);
        var cipher = Convert.FromBase64String(cipherTextBase64);

        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = key;
        aes.IV = iv;

        using var decryptor = aes.CreateDecryptor();
        var plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
        return Encoding.UTF8.GetString(plain);
    }

    public (string publicKeyPem, string privateKeyPem) GenerateRsaKeyPair()
    {
        using var rsa = RSA.Create(2048);
        var publicPem = rsa.ExportRSAPublicKeyPem();
        var privatePem = rsa.ExportRSAPrivateKeyPem();
        return (publicPem, privatePem);
    }

    public string EncryptRsaToBase64(string plainText, string publicKeyPem)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(publicKeyPem);
        var input = Encoding.UTF8.GetBytes(plainText);
        var cipher = rsa.Encrypt(input, RSAEncryptionPadding.OaepSHA256);
        return Convert.ToBase64String(cipher);
    }

    public string DecryptRsaFromBase64(string cipherTextBase64, string privateKeyPem)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);
        var cipher = Convert.FromBase64String(cipherTextBase64);
        var plain = rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256);
        return Encoding.UTF8.GetString(plain);
    }
}

