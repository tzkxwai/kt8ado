using kt8_ado.Models;
using kt8_ado.Services;
using Microsoft.AspNetCore.Mvc;

namespace kt8_ado.Controllers;

public class CryptoController : Controller
{
    private readonly CryptoService _crypto;

    public CryptoController(CryptoService crypto)
    {
        _crypto = crypto;
    }

    [HttpGet]
    public IActionResult Index()
    {
        var model = new CryptoViewModel();
        var (key, iv) = _crypto.GenerateAesKey();
        model.AesKeyBase64 = key;
        model.AesIvBase64 = iv;
        var (pub, priv) = _crypto.GenerateRsaKeyPair();
        model.RsaPublicKeyPem = pub;
        model.RsaPrivateKeyPem = priv;
        return View(model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult GenerateAes(CryptoViewModel model)
    {
        try
        {
            var (key, iv) = _crypto.GenerateAesKey();
            model.AesKeyBase64 = key;
            model.AesIvBase64 = iv;
        }
        catch (Exception ex)
        {
            model.Error = ex.Message;
        }

        return View("Index", model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult GenerateRsa(CryptoViewModel model)
    {
        try
        {
            var (pub, priv) = _crypto.GenerateRsaKeyPair();
            model.RsaPublicKeyPem = pub;
            model.RsaPrivateKeyPem = priv;
        }
        catch (Exception ex)
        {
            model.Error = ex.Message;
        }

        return View("Index", model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Encrypt(CryptoViewModel model)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(model.PlainText))
            {
                model.Error = "Введите текст для шифрования.";
                return View("Index", model);
            }

            model.Error = null;

            if (model.Algorithm == CryptoAlgorithm.Aes)
            {
                if (string.IsNullOrWhiteSpace(model.AesKeyBase64) || string.IsNullOrWhiteSpace(model.AesIvBase64))
                {
                    var (key, iv) = _crypto.GenerateAesKey();
                    model.AesKeyBase64 = key;
                    model.AesIvBase64 = iv;
                }

                model.CipherTextBase64 = _crypto.EncryptAesToBase64(model.PlainText, model.AesKeyBase64!, model.AesIvBase64!);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(model.RsaPublicKeyPem))
                {
                    var (pub, priv) = _crypto.GenerateRsaKeyPair();
                    model.RsaPublicKeyPem = pub;
                    model.RsaPrivateKeyPem ??= priv;
                }

                model.CipherTextBase64 = _crypto.EncryptRsaToBase64(model.PlainText, model.RsaPublicKeyPem!);
            }
        }
        catch (Exception ex)
        {
            model.Error = ex.Message;
        }

        return View("Index", model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Decrypt(CryptoViewModel model)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(model.CipherTextBase64))
            {
                model.Error = "Введите шифртекст (Base64) для дешифрования.";
                return View("Index", model);
            }

            model.Error = null;

            if (model.Algorithm == CryptoAlgorithm.Aes)
            {
                if (string.IsNullOrWhiteSpace(model.AesKeyBase64) || string.IsNullOrWhiteSpace(model.AesIvBase64))
                {
                    model.Error = "Для AES нужны ключ и IV.";
                    return View("Index", model);
                }

                model.PlainText = _crypto.DecryptAesFromBase64(model.CipherTextBase64, model.AesKeyBase64, model.AesIvBase64);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(model.RsaPrivateKeyPem))
                {
                    model.Error = "Для RSA нужен приватный ключ (PEM).";
                    return View("Index", model);
                }

                model.PlainText = _crypto.DecryptRsaFromBase64(model.CipherTextBase64, model.RsaPrivateKeyPem);
            }
        }
        catch (Exception ex)
        {
            model.Error = ex.Message;
        }

        return View("Index", model);
    }
}

