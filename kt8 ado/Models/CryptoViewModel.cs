using System.ComponentModel.DataAnnotations;

namespace kt8_ado.Models;

public enum CryptoAlgorithm
{
    Aes = 1,
    Rsa = 2
}

public class CryptoViewModel
{
    [Display(Name = "Алгоритм")]
    public CryptoAlgorithm Algorithm { get; set; } = CryptoAlgorithm.Aes;

    [Display(Name = "Текст (вход)")]
    [DataType(DataType.MultilineText)]
    public string? PlainText { get; set; }

    [Display(Name = "Шифртекст (Base64)")]
    [DataType(DataType.MultilineText)]
    public string? CipherTextBase64 { get; set; }

    [Display(Name = "AES ключ (Base64)")]
    public string? AesKeyBase64 { get; set; }

    [Display(Name = "AES IV (Base64)")]
    public string? AesIvBase64 { get; set; }

    [Display(Name = "RSA Public Key (PEM)")]
    [DataType(DataType.MultilineText)]
    public string? RsaPublicKeyPem { get; set; }

    [Display(Name = "RSA Private Key (PEM)")]
    [DataType(DataType.MultilineText)]
    public string? RsaPrivateKeyPem { get; set; }

    public string? Error { get; set; }
}

