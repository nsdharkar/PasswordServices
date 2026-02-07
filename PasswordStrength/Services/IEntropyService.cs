namespace PasswordStrength.Services
{
    public interface IEntropyService
    {
        double CalculateEntropy(string password);
        string GetStrength(double entropy); 
    }
}
