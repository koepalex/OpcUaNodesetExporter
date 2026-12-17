using Microsoft.Extensions.Logging.Abstractions;
using OpcUaNodesetExporter.OpcUa;

namespace OpcUaNodesetExporter.Tests;

public class CertificateManagerTests
{
    [Fact]
    public void SecurityConfiguration_UsesDirectoryStoreRoots()
    {
        var root = Path.Combine(Path.GetTempPath(), "opcua-cert-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var manager = new CertificateManager(NullLogger<CertificateManager>.Instance, root);
            var security = manager.CreateSecurityConfiguration("TestClient");

            Assert.Equal(Path.Combine(root, "trusted"), security.TrustedPeerCertificates.StorePath);
            Assert.Equal(Path.Combine(root, "issuers"), security.TrustedIssuerCertificates.StorePath);
            Assert.False(security.AutoAcceptUntrustedCertificates);
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
    }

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

    [Fact]
    public async Task GetOrCreateApplicationCertificate_RecoversFromIncompletePfx()
    {
        var root = Path.Combine(Path.GetTempPath(), "opcua-cert-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var manager = new CertificateManager(NullLogger<CertificateManager>.Instance, root);
            File.WriteAllBytes(Path.Combine(manager.OwnPrivatePath, "incomplete.pfx"), []);

            using var first = await manager.GetOrCreateApplicationCertificateAsync("TestClient", "urn:test:client");
            using var second = await manager.GetOrCreateApplicationCertificateAsync("TestClient", "urn:test:client");

            Assert.True(first.HasPrivateKey);
            Assert.True(second.HasPrivateKey);
            Assert.Equal(first.Thumbprint, second.Thumbprint);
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
