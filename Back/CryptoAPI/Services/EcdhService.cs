using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio ECDH — Intercambio de llaves con Curvas Elípticas
    /// Genera un secreto compartido entre dos partes y lo usa como clave AES.
    /// </summary>
    public static class EcdhService
    {
        /// <summary>
        /// Genera un par de llaves ECDH.
        /// Retorna la llave pública y privada en formato Base64.
        /// Usamos el formato XML-like para mantener consistencia con los demás algoritmos.
        /// </summary>
        public static (string PublicKey, string PrivateKey) GenerarLlaves()
        {
            using (ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                // Exportar llaves
                var privateKeyBytes = ecdh.ExportECPrivateKey();
                var publicKeyBytes = ecdh.ExportSubjectPublicKeyInfo();

                // Formato XML-like para mantener consistencia
                string publicKeyXml = $"<ECDHPublicKey>{Convert.ToBase64String(publicKeyBytes)}</ECDHPublicKey>";
                string privateKeyXml = $"<ECDHKeyPair><PublicKey>{Convert.ToBase64String(publicKeyBytes)}</PublicKey><PrivateKey>{Convert.ToBase64String(privateKeyBytes)}</PrivateKey></ECDHKeyPair>";

                return (publicKeyXml, privateKeyXml);
            }
        }

        /// <summary>
        /// Encripta datos usando ECDH.
        /// Genera un par efímero, deriva una clave compartida con la pública del receptor,
        /// y cifra los datos con AES usando esa clave.
        /// </summary>
        public static byte[] Encriptar(byte[] data, string xmlPublicKey)
        {
            // Extraer la llave pública del receptor
            byte[] recipientPublicKeyBytes = ExtractPublicKeyBytes(xmlPublicKey);

            // Generar par efímero
            using (ECDiffieHellman ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                byte[] ephemeralPublicKey = ephemeral.ExportSubjectPublicKeyInfo();

                // Importar la llave pública del receptor
                using (ECDiffieHellman recipientEcdh = ECDiffieHellman.Create())
                {
                    recipientEcdh.ImportSubjectPublicKeyInfo(recipientPublicKeyBytes, out _);

                    // Derivar secreto compartido
                    byte[] sharedSecret = ephemeral.DeriveKeyMaterial(recipientEcdh.PublicKey);

                    // Usar el secreto como clave AES
                    using (Aes aes = Aes.Create())
                    {
                        aes.Key = sharedSecret; // SHA256 produce 32 bytes = AES-256
                        aes.GenerateIV();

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

                        // Formato: [ephPubKeyLen(4)][ivLen(4)][ephPubKey][iv][encData]
                        using (MemoryStream result = new MemoryStream())
                        {
                            result.Write(BitConverter.GetBytes(ephemeralPublicKey.Length), 0, 4);
                            result.Write(BitConverter.GetBytes(aes.IV.Length), 0, 4);
                            result.Write(ephemeralPublicKey, 0, ephemeralPublicKey.Length);
                            result.Write(aes.IV, 0, aes.IV.Length);
                            result.Write(encryptedData, 0, encryptedData.Length);
                            return result.ToArray();
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Desencripta datos usando ECDH.
        /// Lee la llave pública efímera del archivo, combina con la privada del receptor
        /// para derivar el secreto, y desencripta con AES.
        /// </summary>
        public static byte[] Desencriptar(byte[] cipherData, string xmlPrivateKey)
        {
            // Extraer la llave privada del receptor
            byte[] recipientPrivateKeyBytes = ExtractPrivateKeyBytes(xmlPrivateKey);

            // Leer longitudes
            int ephKeyLen = BitConverter.ToInt32(cipherData, 0);
            int ivLen = BitConverter.ToInt32(cipherData, 4);

            // Extraer llave pública efímera
            byte[] ephemeralPublicKey = new byte[ephKeyLen];
            Array.Copy(cipherData, 8, ephemeralPublicKey, 0, ephKeyLen);

            // Extraer IV
            byte[] iv = new byte[ivLen];
            Array.Copy(cipherData, 8 + ephKeyLen, iv, 0, ivLen);

            // Importar llave privada del receptor
            using (ECDiffieHellman recipientEcdh = ECDiffieHellman.Create())
            {
                recipientEcdh.ImportECPrivateKey(recipientPrivateKeyBytes, out _);

                // Importar llave pública efímera
                using (ECDiffieHellman ephemeralEcdh = ECDiffieHellman.Create())
                {
                    ephemeralEcdh.ImportSubjectPublicKeyInfo(ephemeralPublicKey, out _);

                    // Derivar secreto compartido
                    byte[] sharedSecret = recipientEcdh.DeriveKeyMaterial(ephemeralEcdh.PublicKey);

                    // Desencriptar con AES
                    using (Aes aes = Aes.Create())
                    {
                        aes.Key = sharedSecret;
                        aes.IV = iv;

                        ICryptoTransform decryptor = aes.CreateDecryptor();

                        int dataOffset = 8 + ephKeyLen + ivLen;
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

        private static byte[] ExtractPublicKeyBytes(string xml)
        {
            // Extraer Base64 del formato <ECDHPublicKey>...</ECDHPublicKey>
            // o <PublicKey>...</PublicKey>
            string base64;
            if (xml.Contains("<ECDHPublicKey>"))
            {
                base64 = xml.Replace("<ECDHPublicKey>", "").Replace("</ECDHPublicKey>", "").Trim();
            }
            else
            {
                int start = xml.IndexOf("<PublicKey>") + "<PublicKey>".Length;
                int end = xml.IndexOf("</PublicKey>");
                base64 = xml.Substring(start, end - start).Trim();
            }
            return Convert.FromBase64String(base64);
        }

        private static byte[] ExtractPrivateKeyBytes(string xml)
        {
            int start = xml.IndexOf("<PrivateKey>") + "<PrivateKey>".Length;
            int end = xml.IndexOf("</PrivateKey>");
            string base64 = xml.Substring(start, end - start).Trim();
            return Convert.FromBase64String(base64);
        }
    }
}
