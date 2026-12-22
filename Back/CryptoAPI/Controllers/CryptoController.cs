using Microsoft.AspNetCore.Mvc;
using CryptoAPI.Services;

namespace CryptoAPI.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class CryptoController : ControllerBase
    {
        // ==================== ENCRIPTAR ====================
        [HttpPost("encrypt")]
        [RequestSizeLimit(50_000_000)] // Permitir archivos de hasta 50MB
        public async Task<IActionResult> Encrypt(
            [FromForm] IFormFile file,
            [FromForm] string algorithm,
            [FromForm] string? key,
            [FromForm] string? publicKey,
            [FromForm] IFormFile? publicKeyFile)
        {
            try
            {
                byte[] fileBytes = await ReadFileBytes(file);
                string? pubKey = publicKey ?? await ReadFormFileText(publicKeyFile);

                byte[] result = algorithm.ToLower() switch
                {
                    "rijndael" => RijndaelService.Encriptar(fileBytes, key ?? ""),
                    "tripledes" => TripleDesService.Encriptar(fileBytes, key ?? ""),
                    "rc2" => Rc2Service.Encriptar(fileBytes, key ?? ""),
                    "rsa" => RsaService.Encriptar(fileBytes, pubKey ?? ""),
                    "ecdh" => EcdhService.Encriptar(fileBytes, pubKey ?? ""),
                    _ => throw new ArgumentException($"Algoritmo no soportado: {algorithm}")
                };

                string outputName = file.FileName + ".enc";
                return File(result, "application/octet-stream", outputName);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        // ==================== DESENCRIPTAR ====================
        [HttpPost("decrypt")]
        [RequestSizeLimit(50_000_000)]
        public async Task<IActionResult> Decrypt(
            [FromForm] IFormFile file,
            [FromForm] string algorithm,
            [FromForm] string? key,
            [FromForm] string? privateKey,
            [FromForm] IFormFile? privateKeyFile)
        {
            try
            {
                byte[] fileBytes = await ReadFileBytes(file);
                string? privKey = privateKey ?? await ReadFormFileText(privateKeyFile);

                byte[] result = algorithm.ToLower() switch
                {
                    "rijndael" => RijndaelService.Desencriptar(fileBytes, key ?? ""),
                    "tripledes" => TripleDesService.Desencriptar(fileBytes, key ?? ""),
                    "rc2" => Rc2Service.Desencriptar(fileBytes, key ?? ""),
                    "rsa" => RsaService.Desencriptar(fileBytes, privKey ?? ""),
                    "ecdh" => EcdhService.Desencriptar(fileBytes, privKey ?? ""),
                    _ => throw new ArgumentException($"Algoritmo no soportado: {algorithm}")
                };

                // Quitar la extensión .enc del nombre
                string outputName = file.FileName.EndsWith(".enc")
                    ? file.FileName[..^4]
                    : "descifrado_" + file.FileName;

                return File(result, "application/octet-stream", outputName);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        // ==================== FIRMAR (DSA) ====================
        [HttpPost("sign")]
        [RequestSizeLimit(50_000_000)]
        public async Task<IActionResult> Sign(
            [FromForm] IFormFile file,
            [FromForm] string algorithm,
            [FromForm] string? privateKey,
            [FromForm] IFormFile? privateKeyFile)
        {
            try
            {
                byte[] fileBytes = await ReadFileBytes(file);
                string? privKey = privateKey ?? await ReadFormFileText(privateKeyFile);

                if (algorithm.ToLower() != "dsa")
                    return BadRequest(new { message = "Solo DSA soporta firma digital" });

                byte[] signature = DsaService.Firmar(fileBytes, privKey ?? "");
                string outputName = file.FileName + ".sig";
                return File(signature, "application/octet-stream", outputName);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        // ==================== VERIFICAR (DSA) ====================
        [HttpPost("verify")]
        [RequestSizeLimit(50_000_000)]
        public async Task<IActionResult> Verify(
            [FromForm] IFormFile file,
            [FromForm] string algorithm,
            [FromForm] string? publicKey,
            [FromForm] IFormFile? publicKeyFile)
        {
            try
            {
                byte[] fileBytes = await ReadFileBytes(file);
                string? pubKey = publicKey ?? await ReadFormFileText(publicKeyFile);

                if (algorithm.ToLower() != "dsa")
                    return BadRequest(new { message = "Solo DSA soporta verificación de firma" });

                // Para verificar necesitamos el archivo original y la firma.
                // El archivo .sig contiene solo la firma, necesitamos
                // que el usuario envíe el archivo original
                // Por ahora retornamos que la operación requiere ambos archivos
                return Ok(new { valid = false, message = "Para verificar, necesitas el archivo original y el archivo .sig" });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        // ==================== GENERAR LLAVES ====================
        [HttpPost("generate-keys")]
        public IActionResult GenerateKeys([FromBody] GenerateKeysRequest request)
        {
            try
            {
                var (publicKey, privateKey) = request.Algorithm.ToLower() switch
                {
                    "rsa" => RsaService.GenerarLlaves(),
                    "dsa" => DsaService.GenerarLlaves(),
                    "ecdh" => EcdhService.GenerarLlaves(),
                    _ => throw new ArgumentException($"Algoritmo asimétrico no soportado: {request.Algorithm}")
                };

                return Ok(new
                {
                    publicKey,
                    privateKey,
                    algorithm = request.Algorithm,
                    message = "Llaves generadas exitosamente"
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        // ==================== HELPERS ====================
        private static async Task<byte[]> ReadFileBytes(IFormFile file)
        {
            using var ms = new MemoryStream();
            await file.CopyToAsync(ms);
            return ms.ToArray();
        }

        private static async Task<string?> ReadFormFileText(IFormFile? file)
        {
            if (file == null) return null;
            using var reader = new StreamReader(file.OpenReadStream());
            return await reader.ReadToEndAsync();
        }
    }

    public class GenerateKeysRequest
    {
        public string Algorithm { get; set; } = "";
    }
}
