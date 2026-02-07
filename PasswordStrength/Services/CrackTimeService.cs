namespace PasswordStrength.Services
{
    public class CrackTimeService : ICrackTimeService
    {
        private readonly ILogger<CrackTimeService> _logger;

        public CrackTimeService(ILogger<CrackTimeService> logger)
        {
            _logger = logger;
        }

        public string Estimate(double entropy)
        {
            try
            {
                if (entropy <= 0)
                {
                    _logger.LogWarning("Estimate called with non-positive entropy: {Entropy}", entropy);
                    return "Instantly";
                }
                    

                double guessesPerSecond = 1e10;
                double avgGuesses = Math.Pow(2, entropy - 1);
                double seconds = avgGuesses / guessesPerSecond;

                return seconds switch
                {
                    < 60 => "Instantly",
                    < 3600 => $"{seconds / 60:N1} minutes",
                    < 86400 => $"{seconds / 3600:N1} hours",
                    < 31536000 => $"{seconds / 86400:N1} days",
                    < 3153600000 => $"{seconds / 31536000:N1} years",
                    _ => $"{seconds / 3153600000:N1} centuries"
                };
            }
            catch
            {
                _logger.LogError("An error occurred while estimating crack time for entropy: {Entropy}", entropy);
                return "Unknown";
            }
        }
    }
}
