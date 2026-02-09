using System.Security.Cryptography;
using System.Text;

namespace PasswordStrength.Services
{
    public class HibpService : IHibpService
    {
        private readonly ILogger<HibpService> _logger;
        private readonly HttpClient _httpClient;

        public HibpService(HttpClient httpClient, ILogger<HibpService> logger)
        {
            _httpClient = httpClient;
            _logger = logger;
        }

        public async Task<bool> IsBreached(string password)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning("Password is null or whitespace. HIBPService");
                    return false;
                }
                    
                using var sha1 = SHA1.Create();
                var hashBytes = sha1.ComputeHash(Encoding.UTF8.GetBytes(password));
                var hash = BitConverter.ToString(hashBytes).Replace("-", "");

                string prefix = hash.Substring(0, 5);
                string suffix = hash.Substring(5);

                //using var client = new HttpClient();
                _httpClient.DefaultRequestHeaders.Add("User-Agent", "PasswordChecker");

                var response = await _httpClient.GetStringAsync($"https://api.pwnedpasswords.com/range/{prefix}");

               return response
                    .Split('\n')
                    .Any(line => line.StartsWith(suffix, StringComparison.OrdinalIgnoreCase));
                
            }
            catch (HttpRequestException ex)
            {
                _logger.LogError(ex, "Error connecting to HIBP API. Please check your network connection.");
                return false;
            }
            catch
            {
                _logger.LogError("An unexpected error occurred while checking the password against HIBP API."); 
                return false;
            }
        }
    }
}
