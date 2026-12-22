using System.Security.Cryptography;
using System.Text;

namespace CryptoAPI.Services
{
    /// <summary>
    /// Servicio DSA — Firma Digital
    /// Firma archivos con llave privada y verifica con la pública.
    /// </summary>
    public static class DsaService
    {
        /// <summary>
        /// Genera un par de llaves DSA en formato XML.
        /// </summary>
        public static (string PublicKey, string PrivateKey) GenerarLlaves()
        {
            using (DSA dsa = DSA.Create(2048))
            {
                string publicKey = dsa.ToXmlString(false);
                string privateKey = dsa.ToXmlString(true);
                return (publicKey, privateKey);
            }
        }

        /// <summary>
        /// Firma un archivo con la llave privada DSA.
        /// Retorna la firma digital como arreglo de bytes.
        /// </summary>
        public static byte[] Firmar(byte[] data, string xmlPrivateKey)
        {
            using (DSA dsa = DSA.Create())
            {
                dsa.FromXmlString(xmlPrivateKey);

                // Calcular hash del archivo
                byte[] hash;
                using (SHA256 sha256 = SHA256.Create())
                {
                    hash = sha256.ComputeHash(data);
                }

                // Firmar el hash
                byte[] signature = dsa.CreateSignature(hash);
                return signature;
            }
        }

        /// <summary>
        /// Verifica la firma de un archivo con la llave pública DSA.
        /// </summary>
        public static bool Verificar(byte[] data, byte[] signature, string xmlPublicKey)
        {
            using (DSA dsa = DSA.Create())
            {
                dsa.FromXmlString(xmlPublicKey);

                // Calcular hash del archivo
                byte[] hash;
                using (SHA256 sha256 = SHA256.Create())
                {
                    hash = sha256.ComputeHash(data);
                }

                // Verificar firma
                return dsa.VerifySignature(hash, signature);
            }
        }
    }
}
