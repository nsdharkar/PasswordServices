namespace PasswordStrength.Services
{
    public class EntropyService : IEntropyService
    {
        private readonly ILogger<EntropyService> _logger;

        public EntropyService(ILogger<EntropyService> logger)
        {
            _logger = logger;
        }

        public double CalculateEntropy(string password)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning("CalculateEntropy called with empty password");
                    return 0;
                }
                    

                bool lower = false, upper = false, digit = false, symbol = false;

                foreach (char c in password)
                {
                    if (char.IsLower(c)) lower = true;
                    else if (char.IsUpper(c)) upper = true;
                    else if (char.IsDigit(c)) digit = true;
                    else symbol = true;
                }

                int charsetSize = 0;
                if (lower) charsetSize += 26;
                if (upper) charsetSize += 26;
                if (digit) charsetSize += 10;
                if (symbol) charsetSize += 32; 

                return Math.Round(password.Length * Math.Log2(charsetSize), 2);
            }
            catch
            {
                _logger.LogError("An error occurred while calculating entropy for password: {Password}", password);
                return 0;
            }
        }

        public string GetStrength(double entropy)
        {
            try
            {
                return entropy switch
                {
                    < 28 => "Very Weak",
                    < 36 => "Weak",
                    < 60 => "Medium",
                    < 80 => "Strong",
                    _ => "Very Strong"
                };
            }
            catch
            {
                _logger.LogError("An error occurred while determining strength for entropy: {Entropy}", entropy);
                return "Very Weak";
            }
        }
    }
}
