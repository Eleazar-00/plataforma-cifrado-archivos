using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio de cifrado Triple DES — Simétrico
    /// </summary>
    public static class TripleDesService
    {
        public static byte[] Encriptar(byte[] data, string password)
        {
            using (TripleDES tripleDES = TripleDES.Create())
            {
                var keyIv = DeriveKeyAndIV(password, 24, 8); // 3DES: key 24 bytes, IV 8 bytes
                tripleDES.Key = keyIv.Key;
                tripleDES.IV = keyIv.IV;
                tripleDES.Mode = CipherMode.CBC;
                tripleDES.Padding = PaddingMode.PKCS7;

                ICryptoTransform encryptor = tripleDES.CreateEncryptor();

                using (MemoryStream ms = new MemoryStream())
                {
                    // Guardar IV al inicio
                    ms.Write(tripleDES.IV, 0, tripleDES.IV.Length);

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
            using (TripleDES tripleDES = TripleDES.Create())
            {
                int ivSize = 8;
                byte[] iv = new byte[ivSize];
                Array.Copy(cipherData, 0, iv, 0, ivSize);

                var key = DeriveKey(password, 24);
                tripleDES.Key = key;
                tripleDES.IV = iv;
                tripleDES.Mode = CipherMode.CBC;
                tripleDES.Padding = PaddingMode.PKCS7;

                ICryptoTransform decryptor = tripleDES.CreateDecryptor();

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
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("3DesSalt2024"), 10000, HashAlgorithmName.SHA256))
            {
                byte[] key = deriveBytes.GetBytes(keySize);
                byte[] iv = deriveBytes.GetBytes(ivSize);
                return (key, iv);
            }
        }

        private static byte[] DeriveKey(string password, int keySize)
        {
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("3DesSalt2024"), 10000, HashAlgorithmName.SHA256))
            {
                return deriveBytes.GetBytes(keySize);
            }
        }
    }
}
