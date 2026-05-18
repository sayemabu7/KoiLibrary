using System.Net.Http.Headers;

namespace LibraryManagementSystem.Services
{
    public interface IEmailService
    {
        Task SendAsync(string toEmail, string subject, string htmlBody);
    }

    public class ResendEmailService : IEmailService
    {
        private readonly HttpClient _http;
        private readonly IConfiguration _config;

        public ResendEmailService(HttpClient http, IConfiguration config)
        {
            _http = http;
            _config = config;
        }

        public async Task SendAsync(string toEmail, string subject, string htmlBody)
        {
            var apiKey = _config["RESEND_API_KEY"]
                ?? throw new InvalidOperationException("RESEND_API_KEY is not configured.");

            var from = _config["RESEND_FROM"] ?? "KOI Library <onboarding@resend.dev>";

            var payload = new
            {
                from,
                to = new[] { toEmail },
                subject,
                html = htmlBody
            };

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var request = new HttpRequestMessage(HttpMethod.Post, "https://api.resend.com/emails");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            request.Content = JsonContent.Create(payload);

            var response = await _http.SendAsync(request, cts.Token);
            response.EnsureSuccessStatusCode();
        }
    }
}
