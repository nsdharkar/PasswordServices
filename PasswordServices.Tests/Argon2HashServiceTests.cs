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
    public class Argon2HashServiceTests
    {
        private readonly Mock<ILogger<Argon2HashService>> _loggerMock;
        private readonly Argon2HashService _service;

        public Argon2HashServiceTests()
        {
            _loggerMock = new Mock<ILogger<Argon2HashService>>();
            _service = new Argon2HashService(_loggerMock.Object);
        }

        // ================================
        // HASH TESTS
        // ================================

        [Fact]
        public void Hash_ShouldReturnValidHash_WhenPasswordIsValid()
        {
            // Arrange
            string password = "StrongPassword123!";

            // Act
            string hash = _service.Hash(password);

            // Assert
            hash.Should().NotBeNullOrEmpty();
            hash.Should().StartWith("$argon2"); // Argon2 hashes start with this
        }

        [Fact]
        public void Hash_ShouldThrowArgumentException_WhenPasswordEmpty()
        {
            // Act
            Action act = () => _service.Hash("");

            // Assert
            act.Should().Throw<ArgumentException>()
                .WithMessage("Password cannot be empty.");
        }

        [Fact]
        public void Hash_ShouldThrowArgumentException_WhenPasswordNull()
        {
            // Act
            Action act = () => _service.Hash(null!);

            // Assert
            act.Should().Throw<ArgumentException>();
        }

        // ================================
        // VERIFY TESTS
        // ================================

        [Fact]
        public void Verify_ShouldReturnTrue_WhenPasswordMatchesHash()
        {
            // Arrange
            string password = "TestPassword123!";
            string hash = _service.Hash(password);

            // Act
            bool result = _service.Verify(password, hash);

            // Assert
            result.Should().BeTrue();
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenPasswordDoesNotMatch()
        {
            // Arrange
            string password = "TestPassword123!";
            string wrongPassword = "WrongPassword!";
            string hash = _service.Hash(password);

            // Act
            bool result = _service.Verify(wrongPassword, hash);

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenPasswordEmpty()
        {
            // Act
            bool result = _service.Verify("", "hash");

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenHashEmpty()
        {
            // Act
            bool result = _service.Verify("password", "");

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenPasswordAndHashNull()
        {
            // Act
            bool result = _service.Verify(null!, null!);

            // Assert
            result.Should().BeFalse();
        }

        [Fact]
        public void Verify_ShouldReturnFalse_WhenHashInvalidFormat()
        {
            // Arrange
            string password = "password";
            string invalidHash = "invalidhash";

            // Act
            bool result = _service.Verify(password, invalidHash);

            // Assert
            result.Should().BeFalse();
        }
    }
}
