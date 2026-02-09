using Microsoft.Extensions.Logging;
using Moq;
using Moq.Protected;
using PasswordStrength.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;

namespace PasswordServices.Tests
{
    public class HibpServiceTests
    {
        private readonly Mock<ILogger<HibpService>> _loggerMock;

        public HibpServiceTests()
        {
            _loggerMock = new Mock<ILogger<HibpService>>();
        }

        private HttpClient CreateMockHttpClient(string response, HttpStatusCode statusCode = HttpStatusCode.OK)
        {
            var handlerMock = new Mock<HttpMessageHandler>();

            handlerMock
               .Protected()
               .Setup<Task<HttpResponseMessage>>(
                   "SendAsync",
                   ItExpr.IsAny<HttpRequestMessage>(),
                   ItExpr.IsAny<CancellationToken>())
               .ReturnsAsync(new HttpResponseMessage
               {
                   StatusCode = statusCode,
                   Content = new StringContent(response)
               });

            return new HttpClient(handlerMock.Object);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnFalse_WhenPasswordIsNull()
        {
            var client = CreateMockHttpClient("");

            var service = new HibpService(client, _loggerMock.Object);

            var result = await service.IsBreached(null!);

            Assert.False(result);

            _loggerMock.Verify(
                x => x.Log(
                    LogLevel.Warning,
                    It.IsAny<EventId>(),
                    It.IsAny<It.IsAnyType>(),
                    It.IsAny<Exception>(),
                    It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
                Times.Once);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnFalse_WhenPasswordIsEmpty()
        {
            var client = CreateMockHttpClient("");

            var service = new HibpService(client, _loggerMock.Object);

            var result = await service.IsBreached("");

            Assert.False(result);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnTrue_WhenPasswordIsBreached()
        {
            string fakeResponse =
                "ABCDEF1234567890ABCDEF1234567890ABC:100\n" +
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2";

            var client = CreateMockHttpClient(fakeResponse);

            var service = new HibpService(client, _loggerMock.Object);

            // password whose suffix matches ABCDEF...
            var result = await service.IsBreached("password");

            Assert.True(result);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnFalse_WhenPasswordNotBreached()
        {
            string fakeResponse =
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\n" +
                "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE:5";

            var client = CreateMockHttpClient(fakeResponse);

            var service = new HibpService(client, _loggerMock.Object);

            var result = await service.IsBreached("uniqueStrongPassword123!");

            Assert.False(result);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnFalse_WhenHttpFails()
        {
            var handlerMock = new Mock<HttpMessageHandler>(MockBehavior.Strict);

            handlerMock
               .Protected()
               .Setup<Task<HttpResponseMessage>>(
                   "SendAsync",
                   ItExpr.IsAny<HttpRequestMessage>(),
                   ItExpr.IsAny<CancellationToken>())
               .ThrowsAsync(new HttpRequestException("Network error"));

            var client = new HttpClient(handlerMock.Object);

            var service = new HibpService(client, _loggerMock.Object);

            var result = await service.IsBreached("SomePassword123!");

            Assert.False(result);

            _loggerMock.Verify(
                x => x.Log(
                    LogLevel.Error,
                    It.IsAny<EventId>(),
                    It.IsAny<It.IsAnyType>(),
                    It.IsAny<HttpRequestException>(),
                    It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
                Times.Once);
        }

        [Fact]
        public async Task IsBreached_ShouldReturnFalse_WhenUnexpectedExceptionOccurs()
        {
            var handlerMock = new Mock<HttpMessageHandler>(MockBehavior.Strict);

            handlerMock
               .Protected()
               .Setup<Task<HttpResponseMessage>>(
                   "SendAsync",
                   ItExpr.IsAny<HttpRequestMessage>(),
                   ItExpr.IsAny<CancellationToken>())
               .ThrowsAsync(new Exception("Network error"));

            var client = new HttpClient(handlerMock.Object);

            var service = new HibpService(client, _loggerMock.Object);

            var result = await service.IsBreached("password");

            Assert.False(result);
        }
    }
}
