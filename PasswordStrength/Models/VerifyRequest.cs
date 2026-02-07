namespace PasswordStrength.Models
{
    public class VerifyRequest
    {
        public string Password { get; set; } = string.Empty;
        public string Hash { get; set; } = string.Empty;
    }
}
