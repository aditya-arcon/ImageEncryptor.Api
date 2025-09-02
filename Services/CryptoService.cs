using System.Security.Cryptography;
using ImageEncryptor.Api.Models;

namespace ImageEncryptor.Api.Services
{
    public sealed class CryptoService
    {
        public EncryptionResult Encrypt(byte[] plaintext, string password, int iterations)
        {
            var salt = RandomNumberGenerator.GetBytes(32);
            using var derive = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
            var key = derive.GetBytes(32); // 256-bit

            var nonce = RandomNumberGenerator.GetBytes(12); // 96-bit
            var tag = new byte[16];
            var ciphertext = new byte[plaintext.Length];

            using (var aes = new AesGcm(key, tagSizeInBytes: 16))
            {
                aes.Encrypt(nonce, plaintext, ciphertext, tag);
            }

            CryptographicOperations.ZeroMemory(key);

            return new EncryptionResult
            {
                Ciphertext = ciphertext,
                Salt = salt,
                Nonce = nonce,
                Tag = tag,
                Iterations = iterations
            };
        }

        public byte[] Decrypt(EncryptionResult result, string password)
        {
            using var derive = new Rfc2898DeriveBytes(password, result.Salt, result.Iterations, HashAlgorithmName.SHA256);
            var key = derive.GetBytes(32);

            var plaintext = new byte[result.Ciphertext.Length];
            using (var aes = new AesGcm(key, tagSizeInBytes: 16))
            {
                aes.Decrypt(result.Nonce, result.Ciphertext, result.Tag, plaintext);
            }

            CryptographicOperations.ZeroMemory(key);
            return plaintext;
        }
    }
}
