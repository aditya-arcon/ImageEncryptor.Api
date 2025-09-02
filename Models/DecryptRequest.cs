namespace ImageEncryptor.Api.Models
{
    public sealed class DecryptRequest
    {
        public string? Password { get; set; }
        public string? CiphertextB64 { get; set; }
        public string? SaltB64 { get; set; }
        public string? NonceB64 { get; set; }
        public string? TagB64 { get; set; }
        public int? Iterations { get; set; }
    }
}
