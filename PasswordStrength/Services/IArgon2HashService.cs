namespace PasswordStrength.Services
{
    public interface IArgon2HashService
    {
        string Hash(string password);
        bool Verify(string password, string hash);
    }
}
