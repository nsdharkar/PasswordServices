using FluentAssertions;
using Microsoft.Extensions.Logging;
using Moq;
using PasswordStrength.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace PasswordServices.Tests
{
    public class EntropyServiceTests
    {
        private readonly Mock<ILogger<EntropyService>> _loggerMock;
        private readonly EntropyService _service;

        public EntropyServiceTests()
        {
            _loggerMock = new Mock<ILogger<EntropyService>>();
            _service = new EntropyService(_loggerMock.Object);
        }

        // =====================================
        // CalculateEntropy TESTS
        // =====================================

        [Fact]
        public void CalculateEntropy_ShouldReturnZero_WhenPasswordNull()
        {
            var result = _service.CalculateEntropy(null!);

            result.Should().Be(0);
        }

        [Fact]
        public void CalculateEntropy_ShouldReturnZero_WhenPasswordEmpty()
        {
            var result = _service.CalculateEntropy("");

            result.Should().Be(0);
        }

        [Fact]
        public void CalculateEntropy_ShouldReturnZero_WhenPasswordWhitespace()
        {
            var result = _service.CalculateEntropy("   ");

            result.Should().Be(0);
        }

        [Fact]
        public void CalculateEntropy_ShouldCalculateCorrectly_ForLowercaseOnly()
        {
            string password = "abcdef";

            var result = _service.CalculateEntropy(password);

            var expected = Math.Round(password.Length * Math.Log2(26), 2);

            result.Should().Be(expected);
        }

        [Fact]
        public void CalculateEntropy_ShouldCalculateCorrectly_ForUppercaseOnly()
        {
            string password = "ABCDEF";

            var result = _service.CalculateEntropy(password);

            var expected = Math.Round(password.Length * Math.Log2(26), 2);

            result.Should().Be(expected);
        }

        [Fact]
        public void CalculateEntropy_ShouldCalculateCorrectly_ForDigitsOnly()
        {
            string password = "123456";

            var result = _service.CalculateEntropy(password);

            var expected = Math.Round(password.Length * Math.Log2(10), 2);

            result.Should().Be(expected);
        }

        [Fact]
        public void CalculateEntropy_ShouldCalculateCorrectly_ForSymbolsOnly()
        {
            string password = "!@#$%^";

            var result = _service.CalculateEntropy(password);

            var expected = Math.Round(password.Length * Math.Log2(32), 2);

            result.Should().Be(expected);
        }

        [Fact]
        public void CalculateEntropy_ShouldCalculateCorrectly_ForMixedCharacters()
        {
            string password = "Abc123!";

            int charsetSize = 26 + 26 + 10 + 32;

            var expected = Math.Round(password.Length * Math.Log2(charsetSize), 2);

            var result = _service.CalculateEntropy(password);

            result.Should().Be(expected);
        }

        [Fact]
        public void CalculateEntropy_ShouldIncrease_WithPasswordLength()
        {
            var weak = _service.CalculateEntropy("abc");
            var strong = _service.CalculateEntropy("abcdefgh");

            strong.Should().BeGreaterThan(weak);
        }

        // =====================================
        // GetStrength TESTS
        // =====================================

        [Theory]
        [InlineData(0, "Very Weak")]
        [InlineData(20, "Very Weak")]
        [InlineData(27.9, "Very Weak")]
        [InlineData(28, "Weak")]
        [InlineData(35, "Weak")]
        [InlineData(36, "Medium")]
        [InlineData(59, "Medium")]
        [InlineData(60, "Strong")]
        [InlineData(79, "Strong")]
        [InlineData(80, "Very Strong")]
        [InlineData(120, "Very Strong")]
        public void GetStrength_ShouldReturnCorrectStrength(double entropy, string expected)
        {
            var result = _service.GetStrength(entropy);

            result.Should().Be(expected);
        }

        // =====================================
        // Integration-style test
        // =====================================

        [Fact]
        public void CalculateEntropy_And_GetStrength_ShouldWorkTogether()
        {
            string password = "StrongPassword123!";

            var entropy = _service.CalculateEntropy(password);

            var strength = _service.GetStrength(entropy);

            entropy.Should().BeGreaterThan(60);
            strength.Should().BeOneOf("Strong", "Very Strong");
        }

        // =====================================
        // Edge cases
        // =====================================

        [Fact]
        public void CalculateEntropy_ShouldHandleSingleCharacter()
        {
            var result = _service.CalculateEntropy("a");

            result.Should().BeGreaterThan(0);
        }

        [Fact]
        public void CalculateEntropy_ShouldHandleLongPassword()
        {
            string password = new string('A', 100);

            var result = _service.CalculateEntropy(password);

            result.Should().BeGreaterThan(400);
        }
    }
}
