using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio de cifrado Rijndael (AES) — Simétrico
    /// </summary>
    public static class RijndaelService
    {
        /// <summary>
        /// Encripta un arreglo de bytes con AES usando la clave proporcionada.
        /// </summary>
        public static byte[] Encriptar(byte[] data, string password)
        {
            using (Aes aesAlg = Aes.Create())
            {
                // Derivar clave e IV del password
                var keyIv = DeriveKeyAndIV(password, aesAlg.KeySize / 8, aesAlg.BlockSize / 8);
                aesAlg.Key = keyIv.Key;
                aesAlg.IV = keyIv.IV;

                ICryptoTransform encryptor = aesAlg.CreateEncryptor(aesAlg.Key, aesAlg.IV);

                using (MemoryStream ms = new MemoryStream())
                {
                    // Guardar el IV al inicio para poder desencriptar después
                    ms.Write(aesAlg.IV, 0, aesAlg.IV.Length);

                    using (CryptoStream cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write))
                    {
                        cs.Write(data, 0, data.Length);
                        cs.FlushFinalBlock();
                    }
                    return ms.ToArray();
                }
            }
        }

        /// <summary>
        /// Desencripta un arreglo de bytes con AES.
        /// </summary>
        public static byte[] Desencriptar(byte[] cipherData, string password)
        {
            using (Aes aesAlg = Aes.Create())
            {
                int ivSize = aesAlg.BlockSize / 8;

                // Extraer el IV del inicio de los datos
                byte[] iv = new byte[ivSize];
                Array.Copy(cipherData, 0, iv, 0, ivSize);

                var key = DeriveKey(password, aesAlg.KeySize / 8);
                aesAlg.Key = key;
                aesAlg.IV = iv;

                ICryptoTransform decryptor = aesAlg.CreateDecryptor(aesAlg.Key, aesAlg.IV);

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
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("CryptoSalt2024"), 10000, HashAlgorithmName.SHA256))
            {
                byte[] key = deriveBytes.GetBytes(keySize);
                byte[] iv = deriveBytes.GetBytes(ivSize);
                return (key, iv);
            }
        }

        private static byte[] DeriveKey(string password, int keySize)
        {
            using (var deriveBytes = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("CryptoSalt2024"), 10000, HashAlgorithmName.SHA256))
            {
                return deriveBytes.GetBytes(keySize);
            }
        }
    }
}
