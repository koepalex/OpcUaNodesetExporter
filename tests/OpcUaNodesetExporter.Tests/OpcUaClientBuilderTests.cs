using OpcUaNodesetExporter.OpcUa;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using Opc.Ua;

namespace OpcUaNodesetExporter.Tests;

public class OpcUaClientBuilderTests
{
    [Fact]
    public async Task CertificateAuthentication_CreatesIdentityFromSuppliedPrivateKey()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var builder = OpcUaClientBuilder.Create(NullLoggerFactory.Instance).WithCertificateAuthentication(certificate);

        var identity = await builder.CreateUserIdentityAsync(CancellationToken.None);

        Assert.Equal(UserTokenType.Certificate, identity.TokenType);
    }

    [Fact]
    public void GetEffectiveSessionEndpointUrl_RewritesAuthority_WhenServerAdvertisesInternalEndpoint()
    {
        var requestedEndpoint = new Uri("opc.tcp://localhost:50001");
        const string discoveredEndpoint = "opc.tcp://opcplc:50000/UA/PLC";

        var effectiveEndpoint = OpcUaClientBuilder.GetEffectiveSessionEndpointUrl(requestedEndpoint, discoveredEndpoint);

        Assert.Equal("opc.tcp://localhost:50001/UA/PLC", effectiveEndpoint);
    }

    [Fact]
    public void GetEffectiveSessionEndpointUrl_PreservesDiscoveredPath_WhenAuthorityAlreadyMatches()
    {
        var requestedEndpoint = new Uri("opc.tcp://localhost:50000");
        const string discoveredEndpoint = "opc.tcp://localhost:50000/UA/Server";

        var effectiveEndpoint = OpcUaClientBuilder.GetEffectiveSessionEndpointUrl(requestedEndpoint, discoveredEndpoint);

        Assert.Equal(discoveredEndpoint, effectiveEndpoint);
    }

    [Fact]
    public void GetEffectiveSessionEndpointUrl_PrefersRequestedPath_WhenCallerSuppliesOne()
    {
        var requestedEndpoint = new Uri("opc.tcp://localhost:50001/custom/path");
        const string discoveredEndpoint = "opc.tcp://opcplc:50000/UA/PLC";

        var effectiveEndpoint = OpcUaClientBuilder.GetEffectiveSessionEndpointUrl(requestedEndpoint, discoveredEndpoint);

        Assert.Equal("opc.tcp://localhost:50001/custom/path", effectiveEndpoint);
    }
}
