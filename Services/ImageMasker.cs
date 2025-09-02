using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SixLabors.ImageSharp.Processing;

namespace ImageEncryptor.Api.Services
{
    public enum MaskMode { Alpha, Xor }

    public sealed class ImageMasker
    {
        public byte[] ApplyMask(byte[] imageBytes, byte[] maskBytes, MaskMode mode)
        {
            using var img = Image.Load<Rgba32>(imageBytes);
            using var msk = Image.Load<Rgba32>(maskBytes);

            if (msk.Width != img.Width || msk.Height != img.Height)
            {
                msk.Mutate(x => x.Resize(img.Width, img.Height));
            }

            var width = img.Width;
            var height = img.Height;

            var pixels = new Rgba32[width * height];
            var maskPixels = new Rgba32[width * height];

            img.CopyPixelDataTo(pixels);
            msk.CopyPixelDataTo(maskPixels);

            for (int y = 0; y < height; y++)
            {
                int rowStart = y * width;
                for (int x = 0; x < width; x++)
                {
                    int i = rowStart + x;
                    var p = pixels[i];
                    var mp = maskPixels[i];

                    if (mode == MaskMode.Alpha)
                    {
                        float a = mp.A > 0
                            ? mp.A / 255f
                            : (0.2126f * mp.R + 0.7152f * mp.G + 0.0722f * mp.B) / 255f;

                        pixels[i] = new Rgba32(
                            (byte)(p.R * a),
                            (byte)(p.G * a),
                            (byte)(p.B * a),
                            p.A);
                    }
                    else // XOR
                    {
                        pixels[i] = new Rgba32(
                            (byte)(p.R ^ mp.R),
                            (byte)(p.G ^ mp.G),
                            (byte)(p.B ^ mp.B),
                            p.A);
                    }
                }
            }

            using var outImg = Image.LoadPixelData<Rgba32>(pixels, width, height);
            using var ms = new MemoryStream();
            outImg.SaveAsPng(ms);
            return ms.ToArray();
        }
    }
}
