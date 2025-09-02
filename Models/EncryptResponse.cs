namespace ImageEncryptor.Api.Models
{
    public sealed class EncryptResponse
    {
        public string Algorithm { get; set; } = string.Empty;
        public string Kdf { get; set; } = string.Empty;
        public int Iterations { get; set; }
        public string Mode { get; set; } = string.Empty; // alpha | xor
        public string SaltB64 { get; set; } = string.Empty;
        public string NonceB64 { get; set; } = string.Empty;
        public string TagB64 { get; set; } = string.Empty;
        public string CiphertextB64 { get; set; } = string.Empty;
    }
}
