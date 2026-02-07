namespace PasswordStrength.Services
{
    public interface ICrackTimeService
    {
        string Estimate(double entropy);
    }
}
