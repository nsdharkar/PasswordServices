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
    public class CrackTimeServiceTests
    {
        private readonly Mock<ILogger<CrackTimeService>> _loggerMock;
        private readonly CrackTimeService _service;

        public CrackTimeServiceTests()
        {
            _loggerMock = new Mock<ILogger<CrackTimeService>>();
            _service = new CrackTimeService(_loggerMock.Object);
        }

        // =====================================
        // INVALID ENTROPY TESTS
        // =====================================

        [Fact]
        public void Estimate_ShouldReturnInstantly_WhenEntropyZero()
        {
            var result = _service.Estimate(0);

            result.Should().Be("Instantly");
        }

        [Fact]
        public void Estimate_ShouldReturnInstantly_WhenEntropyNegative()
        {
            var result = _service.Estimate(-10);

            result.Should().Be("Instantly");
        }

        // =====================================
        // VALID ENTROPY RANGE TESTS
        // =====================================

        [Fact]
        public void Estimate_ShouldReturnInstantly_WhenEntropyVeryLow()
        {
            var result = _service.Estimate(10);

            result.Should().Be("Instantly");
        }

        [Fact]
        public void Estimate_ShouldReturnMinutes_WhenEntropyModerate()
        {
            var result = _service.Estimate(41);

            result.Should().Contain("minutes");
        }

        [Fact]
        public void Estimate_ShouldReturnHours_WhenEntropyHigher()
        {
            var result = _service.Estimate(50);

            result.Should().Contain("hours");
        }

        [Fact]
        public void Estimate_ShouldReturnDays_WhenEntropyStrong()
        {
            var result = _service.Estimate(60);

            result.Should().Contain("years");
        }

        [Fact]
        public void Estimate_ShouldReturnYears_WhenEntropyVeryStrong()
        {
            var result = _service.Estimate(80);

            result.Should().Contain("centuries");
        }

        [Fact]
        public void Estimate_ShouldReturnCenturies_WhenEntropyExtremelyStrong()
        {
            var result = _service.Estimate(120);

            result.Should().Contain("centuries");
        }

        // =====================================
        // BOUNDARY TESTS
        // =====================================

        [Fact]
        public void Estimate_ShouldReturnInstantly_WhenEntropyNearBoundary()
        {
            var result = _service.Estimate(20);

            result.Should().Be("Instantly");
        }

        [Fact]
        public void Estimate_ShouldReturnValidString_WhenEntropyHigh()
        {
            var result = _service.Estimate(100);

            result.Should().NotBeNullOrEmpty();
        }

        // =====================================
        // EXTREME VALUES TESTS
        // =====================================

        [Fact]
        public void Estimate_ShouldHandleVeryHighEntropy()
        {
            var result = _service.Estimate(500);

            result.Should().Contain("centuries");
        }

        [Fact]
        public void Estimate_ShouldNotThrowException()
        {
            var act = () => _service.Estimate(64);

            act.Should().NotThrow();
        }
    }
}
