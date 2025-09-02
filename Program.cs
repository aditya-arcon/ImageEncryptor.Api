using Microsoft.AspNetCore.Mvc;
using System.Security.Cryptography;
using ImageEncryptor.Api.Services;
using ImageEncryptor.Api.Models;
using Microsoft.OpenApi.Models;

var builder = WebApplication.CreateBuilder(args);

// ------------------------------------------------------------
// Services
// ------------------------------------------------------------
builder.Services.AddScoped<ImageMasker>();
builder.Services.AddScoped<CryptoService>();

// ------------------------------------------------------------
// Swagger / OpenAPI
// ------------------------------------------------------------
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "ImageEncryptor API",
        Version = "v1",
        Description = "Mask (alpha/xor) and encrypt images with AES-256-GCM; decrypt back to masked PNG."
    });

    options.SupportNonNullableReferenceTypes();

    // Ensure IFormFile shows as file upload
    options.MapType<IFormFile>(() => new OpenApiSchema { Type = "string", Format = "binary" });
});

var app = builder.Build();

// ------------------------------------------------------------
// Diagnostics (dev only)
// ------------------------------------------------------------
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();

    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "ImageEncryptor API v1");
        c.RoutePrefix = "swagger"; // UI at /swagger
    });
}

app.UseHttpsRedirection();

// ------------------------------------------------------------
// POST /api/image/encrypt  (multipart/form-data via a single DTO)
// ------------------------------------------------------------
app.MapPost("/api/image/encrypt", async (
    [FromServices] ImageMasker masker,
    [FromServices] CryptoService crypto,
    [FromForm] EncryptForm form) =>
{
    if (form.Image is null || form.Image.Length == 0) return Results.BadRequest("Missing image");
    if (form.Mask is null || form.Mask.Length == 0) return Results.BadRequest("Missing mask");
    if (string.IsNullOrWhiteSpace(form.Password)) return Results.BadRequest("Missing password");

    var m = (form.Mode ?? "alpha").Trim().ToLowerInvariant() switch
    {
        "alpha" => MaskMode.Alpha,
        "xor" => MaskMode.Xor,
        _ => MaskMode.Alpha
    };

    byte[] imageBytes;
    await using (var ms = new MemoryStream())
    {
        await form.Image.CopyToAsync(ms);
        imageBytes = ms.ToArray();
    }

    byte[] maskBytes;
    await using (var ms = new MemoryStream())
    {
        await form.Mask.CopyToAsync(ms);
        maskBytes = ms.ToArray();
    }

    // Apply mask and encrypt
    var maskedPng = masker.ApplyMask(imageBytes, maskBytes, m);
    var result = crypto.Encrypt(maskedPng, form.Password, form.Iterations ?? 200_000);

    var response = new EncryptResponse
    {
        Algorithm = "AES-256-GCM",
        Kdf = "PBKDF2-SHA256",
        Iterations = result.Iterations,
        Mode = m.ToString().ToLowerInvariant(),
        SaltB64 = Convert.ToBase64String(result.Salt),
        NonceB64 = Convert.ToBase64String(result.Nonce),
        TagB64 = Convert.ToBase64String(result.Tag),
        CiphertextB64 = Convert.ToBase64String(result.Ciphertext)
    };

    return Results.Json(response);
})
.Accepts<EncryptForm>("multipart/form-data")
.Produces<EncryptResponse>(StatusCodes.Status200OK)
.Produces(StatusCodes.Status400BadRequest)
.WithName("EncryptImage")
.DisableAntiforgery();

// ------------------------------------------------------------
// POST /api/image/decrypt (application/json)
// ------------------------------------------------------------
app.MapPost("/api/image/decrypt", (
    [FromServices] CryptoService crypto,
    [FromBody] DecryptRequest request) =>
{
    if (request is null) return Results.BadRequest("Missing request body");
    if (string.IsNullOrWhiteSpace(request.Password)) return Results.BadRequest("Missing password");
    if (string.IsNullOrWhiteSpace(request.CiphertextB64) ||
        string.IsNullOrWhiteSpace(request.SaltB64) ||
        string.IsNullOrWhiteSpace(request.NonceB64) ||
        string.IsNullOrWhiteSpace(request.TagB64))
    {
        return Results.BadRequest("Missing encrypted payload fields");
    }

    try
    {
        var plaintext = crypto.Decrypt(new EncryptionResult
        {
            Ciphertext = Convert.FromBase64String(request.CiphertextB64),
            Salt = Convert.FromBase64String(request.SaltB64),
            Nonce = Convert.FromBase64String(request.NonceB64),
            Tag = Convert.FromBase64String(request.TagB64),
            Iterations = request.Iterations ?? 200_000
        }, request.Password);

        return Results.File(plaintext, "image/png");
    }
    catch (CryptographicException)
    {
        return Results.BadRequest("Decryption failed. Check password and payload.");
    }
})
.Produces(StatusCodes.Status200OK, contentType: "image/png")
.Produces(StatusCodes.Status400BadRequest)
.WithName("DecryptImage")
.DisableAntiforgery();

// ------------------------------------------------------------
// Run
// ------------------------------------------------------------
app.Run();


// ------------------------------------------------------------
// DTO for multipart/form-data (Swagger-friendly)
// ------------------------------------------------------------
namespace ImageEncryptor.Api.Models
{
    public sealed class EncryptForm
    {
        public IFormFile? Image { get; set; }
        public IFormFile? Mask { get; set; }
        public string? Password { get; set; }
        public string? Mode { get; set; }          // "alpha" | "xor"
        public int? Iterations { get; set; }       // PBKDF2 iterations
    }
}
