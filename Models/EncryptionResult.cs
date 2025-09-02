namespace ImageEncryptor.Api.Models
{
    public sealed class EncryptionResult
    {
        public required byte[] Ciphertext { get; init; }
        public required byte[] Salt { get; init; }
        public required byte[] Nonce { get; init; }
        public required byte[] Tag { get; init; }
        public required int Iterations { get; init; }
    }
}
