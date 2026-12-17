using Microsoft.Extensions.Logging.Abstractions;
using OpcUaNodesetExporter.OpcUa;

namespace OpcUaNodesetExporter.Tests;

public class CertificateManagerTests
{
    [Fact]
    public async Task GetOrCreateApplicationCertificate_ReusesCertificateAndPrivateKey()
    {
        var root = Path.Combine(Path.GetTempPath(), "opcua-cert-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var manager = new CertificateManager(NullLogger<CertificateManager>.Instance, root);
            using var first = await manager.GetOrCreateApplicationCertificateAsync("TestClient", "urn:test:client");
            using var second = await manager.GetOrCreateApplicationCertificateAsync("TestClient", "urn:test:client");

            Assert.True(first.HasPrivateKey);
            Assert.True(second.HasPrivateKey);
            Assert.Equal(first.Thumbprint, second.Thumbprint);
            if (!OperatingSystem.IsWindows())
            {
                var path = Assert.Single(Directory.GetFiles(manager.OwnPrivatePath, "*.pfx"));
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
    }
}
