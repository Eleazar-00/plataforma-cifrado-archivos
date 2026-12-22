using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio de cifrado RSA — Asimétrico
    /// Genera llaves XML, encripta con pública, desencripta con privada.
    /// Para archivos grandes: usa RSA para cifrar una clave AES, y AES para el archivo (híbrido).
    /// </summary>
    public static class RsaService
    {
        /// <summary>
        /// Genera un par de llaves RSA en formato XML.
        /// </summary>
        public static (string PublicKey, string PrivateKey) GenerarLlaves()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string publicKey = rsa.ToXmlString(false);  // Solo pública
                string privateKey = rsa.ToXmlString(true);  // Pública + privada
                return (publicKey, privateKey);
            }
        }

        /// <summary>
        /// Encripta datos usando RSA híbrido (RSA + AES).
        /// RSA solo puede cifrar bloques pequeños, así que ciframos una clave AES con RSA
        /// y luego los datos con AES.
        /// </summary>
        public static byte[] Encriptar(byte[] data, string xmlPublicKey)
        {
            using (RSA rsa = RSA.Create())
            {
                rsa.FromXmlString(xmlPublicKey);

                // Generar clave AES aleatoria
                using (Aes aes = Aes.Create())
                {
                    aes.GenerateKey();
                    aes.GenerateIV();

                    // Cifrar la clave AES con RSA
                    byte[] encryptedAesKey = rsa.Encrypt(aes.Key, RSAEncryptionPadding.OaepSHA256);
                    byte[] encryptedAesIV = rsa.Encrypt(aes.IV, RSAEncryptionPadding.OaepSHA256);

                    // Cifrar los datos con AES
                    ICryptoTransform encryptor = aes.CreateEncryptor();
                    byte[] encryptedData;

                    using (MemoryStream ms = new MemoryStream())
                    {
                        using (CryptoStream cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write))
                        {
                            cs.Write(data, 0, data.Length);
                            cs.FlushFinalBlock();
                        }
                        encryptedData = ms.ToArray();
                    }

                    // Formato: [keyLen(4)][ivLen(4)][encKey][encIV][encData]
                    using (MemoryStream result = new MemoryStream())
                    {
                        result.Write(BitConverter.GetBytes(encryptedAesKey.Length), 0, 4);
                        result.Write(BitConverter.GetBytes(encryptedAesIV.Length), 0, 4);
                        result.Write(encryptedAesKey, 0, encryptedAesKey.Length);
                        result.Write(encryptedAesIV, 0, encryptedAesIV.Length);
                        result.Write(encryptedData, 0, encryptedData.Length);
                        return result.ToArray();
                    }
                }
            }
        }

        /// <summary>
        /// Desencripta datos usando RSA híbrido.
        /// </summary>
        public static byte[] Desencriptar(byte[] cipherData, string xmlPrivateKey)
        {
            using (RSA rsa = RSA.Create())
            {
                rsa.FromXmlString(xmlPrivateKey);

                // Leer las longitudes
                int keyLen = BitConverter.ToInt32(cipherData, 0);
                int ivLen = BitConverter.ToInt32(cipherData, 4);

                // Extraer clave AES cifrada
                byte[] encryptedAesKey = new byte[keyLen];
                Array.Copy(cipherData, 8, encryptedAesKey, 0, keyLen);

                byte[] encryptedAesIV = new byte[ivLen];
                Array.Copy(cipherData, 8 + keyLen, encryptedAesIV, 0, ivLen);

                // Desencriptar clave AES con RSA
                byte[] aesKey = rsa.Decrypt(encryptedAesKey, RSAEncryptionPadding.OaepSHA256);
                byte[] aesIV = rsa.Decrypt(encryptedAesIV, RSAEncryptionPadding.OaepSHA256);

                // Desencriptar datos con AES
                using (Aes aes = Aes.Create())
                {
                    aes.Key = aesKey;
                    aes.IV = aesIV;

                    ICryptoTransform decryptor = aes.CreateDecryptor();

                    int dataOffset = 8 + keyLen + ivLen;
                    using (MemoryStream ms = new MemoryStream(cipherData, dataOffset, cipherData.Length - dataOffset))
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
        }
    }
}
