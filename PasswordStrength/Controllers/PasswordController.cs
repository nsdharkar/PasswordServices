using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using PasswordStrength.Models;
using PasswordStrength.Services;

namespace PasswordStrength.Controllers
{
    [ApiController]
    [Route("api/[controller]")]

    public class PasswordController : ControllerBase
    {
        private readonly ILogger<PasswordController> _logger;
        private readonly IArgon2HashService _argon2HashService;
        private readonly IEntropyService _entropyService;
        private readonly IHibpService _hibpService;
        private readonly ICrackTimeService _crackTimeService;

        public PasswordController(ILogger<PasswordController> logger, IArgon2HashService argon2HashService, IEntropyService entropyService, IHibpService hibpService, ICrackTimeService crackTimeService)
        {
            _logger = logger;
            _argon2HashService = argon2HashService;
            _entropyService = entropyService;
            _hibpService = hibpService;
            _crackTimeService = crackTimeService;
        }

        [HttpPost("hash")]
        public IActionResult Hash([FromBody] PasswordRequest request)
        {
            if (string.IsNullOrWhiteSpace(request?.Password))
            {
                _logger.LogWarning("Hash called with empty password");
                return BadRequest("Password cannot be empty.");
            }
                

            try
            {
                _logger.LogInformation("Hashing password");
                string hash = _argon2HashService.Hash(request.Password);

                return Ok(new { Hash = hash });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error hashing password");
                return StatusCode(StatusCodes.Status500InternalServerError, $"Error hashing password: {ex.Message}");
            }
        }

        [HttpPost("verify")]
        public IActionResult Verify([FromBody] VerifyRequest request)
        {

            if (string.IsNullOrWhiteSpace(request?.Password) ||
            string.IsNullOrWhiteSpace(request?.Hash))
            {
                _logger.LogWarning("Verify called with invalid input");
                return BadRequest("Password and hash are required.");
            }
                

            try
            {
                bool isValid = _argon2HashService.Verify(request.Password, request.Hash);
                _logger.LogInformation("Password verification result: {Result}", isValid);
                return Ok(new { IsValid = isValid });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying password");
                return StatusCode(StatusCodes.Status500InternalServerError, $"Error verifying password: {ex.Message}");
            }

        }

        [HttpPost("analyze")]
        public async Task<IActionResult> Analyze([FromBody] PasswordRequest req)
        {
            if (string.IsNullOrWhiteSpace(req?.Password))
            {
                _logger.LogWarning("Analyze called with empty password");
                return BadRequest("Password cannot be empty.");
            }
                

            try
            {
                _logger.LogInformation("Analyzing password strength");
                double entropy = _entropyService.CalculateEntropy(req.Password);
                string strength = _entropyService.GetStrength(entropy);
                bool breached = await _hibpService.IsBreached(req.Password);
                string crackTime = _crackTimeService.Estimate(entropy);

                _logger.LogInformation(
                "Password analysis completed | Entropy={Entropy} | Strength={Strength} | Breached={Breached}",
                entropy, strength, breached);

                return Ok(new
                {
                    EntropyBits = entropy,
                    Strength = strength,
                    IsBreached = breached,
                    EstimatedCrackTime = crackTime
                });
            }
            catch (HttpRequestException)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, "Password Breach Service is currently unavailable. Please try again later.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error analyzing password");
                return StatusCode(StatusCodes.Status500InternalServerError, $"Error analyzing password: {ex.Message}");
            }
        }
    }
}
