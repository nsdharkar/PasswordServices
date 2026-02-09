using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;
using FluentAssertions;
using PasswordStrength.Controllers;
using PasswordStrength.Models;
using PasswordStrength.Services;

namespace PasswordServices.Tests
{
    public class PasswordControllerTests
    {
        private readonly Mock<ILogger<PasswordController>> _loggerMock;
        private readonly Mock<IArgon2HashService> _argonMock;
        private readonly Mock<IEntropyService> _entropyMock;
        private readonly Mock<IHibpService> _hibpMock;
        private readonly Mock<ICrackTimeService> _crackTimeMock;

        private readonly PasswordController _controller;

        public PasswordControllerTests()
        {
            _loggerMock = new Mock<ILogger<PasswordController>>();
            _argonMock = new Mock<IArgon2HashService>();
            _entropyMock = new Mock<IEntropyService>();
            _hibpMock = new Mock<IHibpService>();
            _crackTimeMock = new Mock<ICrackTimeService>();

            _controller = new PasswordController(
                _loggerMock.Object,
                _argonMock.Object,
                _entropyMock.Object,
                _hibpMock.Object,
                _crackTimeMock.Object);
        }

        // =========================
        // HASH TESTS
        // =========================

        [Fact]
        public void Hash_ShouldReturnBadRequest_WhenPasswordEmpty()
        {
            var result = _controller.Hash(new PasswordRequest { Password = "" });

            result.Should().BeOfType<BadRequestObjectResult>();
        }

        [Fact]
        public void Hash_ShouldReturnOk_WithHash()
        {
            var password = "Test123!";
            var hash = "argon2hash";

            _argonMock.Setup(x => x.Hash(password)).Returns(hash);

            var result = _controller.Hash(new PasswordRequest { Password = password });

            var ok = result.Should().BeOfType<OkObjectResult>().Subject;
            ok.Value.Should().BeEquivalentTo(new { Hash = hash });
        }

        [Fact]
        public void Hash_ShouldReturn500_WhenExceptionThrown()
        {
            _argonMock.Setup(x => x.Hash(It.IsAny<string>()))
                .Throws(new Exception("Hash error"));

            var result = _controller.Hash(new PasswordRequest { Password = "test" });

            var obj = result.Should().BeOfType<ObjectResult>().Subject;
            obj.StatusCode.Should().Be(500);
        }

        // =========================
        // VERIFY TESTS
        // =========================

        [Fact]
        public void Verify_ShouldReturnBadRequest_WhenInvalidInput()
        {
            var result = _controller.Verify(new VerifyRequest());

            result.Should().BeOfType<BadRequestObjectResult>();
        }

        [Fact]
        public void Verify_ShouldReturnTrue_WhenPasswordValid()
        {
            _argonMock.Setup(x => x.Verify("password", "hash"))
                .Returns(true);

            var result = _controller.Verify(new VerifyRequest
            {
                Password = "password",
                Hash = "hash"
            });

            var ok = result.Should().BeOfType<OkObjectResult>().Subject;
            ok.Value.Should().BeEquivalentTo(new { IsValid = true });
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenPasswordInvalid()
        {
            _argonMock.Setup(x => x.Verify("password", "hash"))
                .Returns(false);

            var result = _controller.Verify(new VerifyRequest
            {
                Password = "password",
                Hash = "hash"
            });

            var ok = result.Should().BeOfType<OkObjectResult>().Subject;
            ok.Value.Should().BeEquivalentTo(new { IsValid = false });
        }

        [Fact]
        public void Verify_ShouldReturn500_WhenExceptionThrown()
        {
            _argonMock.Setup(x => x.Verify(It.IsAny<string>(), It.IsAny<string>()))
                .Throws(new Exception());

            var result = _controller.Verify(new VerifyRequest
            {
                Password = "test",
                Hash = "hash"
            });

            var obj = result.Should().BeOfType<ObjectResult>().Subject;
            obj.StatusCode.Should().Be(500);
        }

        // =========================
        // ANALYZE TESTS
        // =========================

        [Fact]
        public async Task Analyze_ShouldReturnBadRequest_WhenPasswordEmpty()
        {
            var result = await _controller.Analyze(new PasswordRequest());

            result.Should().BeOfType<BadRequestObjectResult>();
        }

        [Fact]
        public async Task Analyze_ShouldReturnOk_WithCorrectData()
        {
            string password = "StrongPass123!";

            _entropyMock.Setup(x => x.CalculateEntropy(password))
                .Returns(80);

            _entropyMock.Setup(x => x.GetStrength(80))
                .Returns("Very Strong");

            _hibpMock.Setup(x => x.IsBreached(password))
                .ReturnsAsync(false);

            _crackTimeMock.Setup(x => x.Estimate(80))
                .Returns("centuries");

            var result = await _controller.Analyze(new PasswordRequest
            {
                Password = password
            });

            var ok = result.Should().BeOfType<OkObjectResult>().Subject;

            ok.Value.Should().BeEquivalentTo(new
            {
                EntropyBits = 80.0,
                Strength = "Very Strong",
                IsBreached = false,
                EstimatedCrackTime = "centuries"
            });
        }

        [Fact]
        public async Task Analyze_ShouldReturn503_WhenHIBPUnavailable()
        {
            _entropyMock.Setup(x => x.CalculateEntropy(It.IsAny<string>()))
                .Returns(50);

            _entropyMock.Setup(x => x.GetStrength(It.IsAny<double>()))
                .Returns("Medium");

            _hibpMock.Setup(x => x.IsBreached(It.IsAny<string>()))
                .ThrowsAsync(new HttpRequestException());

            var result = await _controller.Analyze(new PasswordRequest
            {
                Password = "test"
            });

            var obj = result.Should().BeOfType<ObjectResult>().Subject;
            obj.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        }

        [Fact]
        public async Task Analyze_ShouldReturn500_WhenExceptionThrown()
        {
            _entropyMock.Setup(x => x.CalculateEntropy(It.IsAny<string>()))
                .Throws(new Exception());

            var result = await _controller.Analyze(new PasswordRequest
            {
                Password = "test"
            });

            var obj = result.Should().BeOfType<ObjectResult>().Subject;
            obj.StatusCode.Should().Be(500);
        }
    }
}
