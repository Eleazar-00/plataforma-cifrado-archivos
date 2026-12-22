using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio de cifrado RC2 — Simétrico
    /// </summary>
    public static class Rc2Service
    {
        public static byte[] Encriptar(byte[] data, string password)
        {
            using (RC2 rc2 = RC2.Create())
            {
                var keyIv = DeriveKeyAndIV(password, 16, 8); // RC2: key 16 bytes, IV 8 bytes
                rc2.Key = keyIv.Key;
                rc2.IV = keyIv.IV;
                rc2.Mode = CipherMode.CBC;
                rc2.Padding = PaddingMode.PKCS7;

                ICryptoTransform encryptor = rc2.CreateEncryptor(rc2.Key, rc2.IV);

                using (MemoryStream ms = new MemoryStream())
                {
                    // Guardar IV al inicio
                    ms.Write(rc2.IV, 0, rc2.IV.Length);

                    using (CryptoStream cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write))
                    {
                        cs.Write(data, 0, data.Length);
                        cs.FlushFinalBlock();
                    }
                    return ms.ToArray();
                }
            }
        }

        public static byte[] Desencriptar(byte[] cipherData, string password)
        {
            using (RC2 rc2 = RC2.Create())
            {
                int ivSize = 8;
                byte[] iv = new byte[ivSize];
                Array.Copy(cipherData, 0, iv, 0, ivSize);

                var key = DeriveKey(password, 16);
                rc2.Key = key;
                rc2.IV = iv;
                rc2.Mode = CipherMode.CBC;
                rc2.Padding = PaddingMode.PKCS7;

                ICryptoTransform decryptor = rc2.CreateDecryptor(rc2.Key, rc2.IV);

                using (MemoryStream ms = new MemoryStream(cipherData, ivSize, cipherData.Length - ivSize))
                {
                    using (CryptoStream cs = new CryptoStream(ms, decryptor, CryptoStreamMode.Read))
                    {
                        using (MemoryStream result = new MemoryStream())
                        {
                            cs.CopyTo(result);
                            return result.ToArray();
                        }
                    }
                }
            }
        }

        private static (byte[] Key, byte[] IV) DeriveKeyAndIV(string password, int keySize, int ivSize)
        {
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("Rc2Salt2024"), 10000, HashAlgorithmName.SHA256))
            {
                byte[] key = deriveBytes.GetBytes(keySize);
                byte[] iv = deriveBytes.GetBytes(ivSize);
                return (key, iv);
            }
        }

        private static byte[] DeriveKey(string password, int keySize)
        {
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("Rc2Salt2024"), 10000, HashAlgorithmName.SHA256))
            {
                return deriveBytes.GetBytes(keySize);
            }
        }
    }
}
