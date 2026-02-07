using Isopoh.Cryptography.Argon2;

namespace PasswordStrength.Services
{
    public class Argon2HashService : IArgon2HashService
    {
        private readonly ILogger<Argon2HashService> _logger;

        public Argon2HashService(ILogger<Argon2HashService> logger)
        {
            _logger = logger;
        }

        public string Hash(string password)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning("Hash called with empty password");
                    throw new ArgumentException("Password cannot be empty.");
                }
                    
                return Argon2.Hash(password, timeCost: 4, memoryCost: 65536, parallelism: 2);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex.Message, "Error hashing password");
                throw;
            }
        }

        public bool Verify(string password, string hash)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(password) ||
                    string.IsNullOrWhiteSpace(hash))
                {
                    _logger.LogWarning("Verify called with invalid input");
                    return false;
                }
                    
                return Argon2.Verify(hash, password);
            }
            catch(Exception ex)
            {
                _logger.LogError(ex.Message, "Error verifying password");
                return false;
            }
        }
    }
}
