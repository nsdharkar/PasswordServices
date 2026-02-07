namespace PasswordStrength.Services
{
    public interface IHibpService
    {
        Task<bool> IsBreached(string password);
    }
}
