using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// Mirrors the certificates and chain policy used by NuGet.Client's signing tests:
// test/TestUtilities/Microsoft.Internal.NuGet.Testing.SignedPackages (CertificateAuthority, TimestampService)
// src/NuGet.Core/NuGet.Packaging/Signing/Utility/CertificateChainUtility.cs (GetCertificateChain)

using var server = new LoopbackHttpServer();

Console.WriteLine($"{RuntimeInformation.OSDescription}; {RuntimeInformation.OSArchitecture}; {RuntimeInformation.FrameworkDescription}");
Console.WriteLine();

// Each scenario uses a brand-new hierarchy and URLs so OS-level AIA caches can't influence later scenarios.
var results = new List<(string Name, bool Passed)>
{
    Run("1. NuGet timestamp validation (intermediate via AIA only, EKU policy, online revocation)",
        supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.Online),
    Run("2. As 1, but intermediate supplied in ExtraStore",
        supplyIntermediate: true, applicationPolicy: true, X509RevocationMode.Online),
    Run("3. As 1, but without timestamping EKU application policy",
        supplyIntermediate: false, applicationPolicy: false, X509RevocationMode.Online),
    Run("4. As 1, but revocation checking disabled",
        supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.NoCheck),
};

// Cross-check with Apple's own tool, so .NET isn't involved in building the chain.
if (OperatingSystem.IsMacOS())
{
    results.Add(VerifyCert("5. macOS `security verify-cert`, intermediate via AIA only", supplyIntermediate: false));
    results.Add(VerifyCert("6. macOS `security verify-cert`, intermediate supplied", supplyIntermediate: true));
}

Console.WriteLine("Summary:");
foreach (var (name, passed) in results)
{
    Console.WriteLine($"  {(passed ? "PASS" : "FAIL")}  {name}");
}

if (!results[0].Passed)
{
    Console.WriteLine();
    Console.WriteLine("Reproduced: NuGet's timestamp certificate chain validation fails.");
    return 1;
}

Console.WriteLine();
Console.WriteLine("Not reproduced: NuGet's timestamp certificate chain validation succeeded.");
return 0;

(string, bool) Run(string name, bool supplyIntermediate, bool applicationPolicy, X509RevocationMode revocationMode)
{
    Console.WriteLine($"== {name}");
    string prefix = $"/{Guid.NewGuid():N}";
    using var hierarchy = Hierarchy.Create(server, prefix);
    server.ResetCounts();

    using var chain = new X509Chain();
    // NuGet's tests trust the root via an in-memory CustomTrustStore, not the keychain.
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(hierarchy.Root);
    // The timestamp CMS uses X509IncludeOption.EndCertOnly, so only the leaf is available.
    chain.ChainPolicy.ExtraStore.Add(hierarchy.Leaf);
    if (supplyIntermediate)
    {
        chain.ChainPolicy.ExtraStore.Add(hierarchy.Intermediate);
    }
    if (applicationPolicy)
    {
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(Oids.TimestampingEku));
    }
    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
    chain.ChainPolicy.RevocationMode = revocationMode;
    chain.ChainPolicy.VerificationTime = DateTime.Now;

    bool built = chain.Build(hierarchy.Leaf);

    Console.WriteLine($"   Build() = {built}; elements = {chain.ChainElements.Count}");
    foreach (X509ChainStatus status in chain.ChainStatus)
    {
        Console.WriteLine($"   chain status: {status.Status}: {status.StatusInformation.Trim()}");
    }
    foreach (X509ChainElement element in chain.ChainElements)
    {
        Console.WriteLine($"   element: {element.Certificate.Subject}");
        foreach (X509ChainStatus status in element.ChainElementStatus)
        {
            Console.WriteLine($"     {status.Status}: {status.StatusInformation.Trim()}");
        }
        element.Certificate.Dispose();
    }
    foreach (var (path, count) in server.GetCounts())
    {
        Console.WriteLine($"   HTTP {path.Replace(prefix, "")}: {count}");
    }

    // Same decision as NuGet's CertificateChainUtility.GetCertificateChain for timestamp certificates:
    // revocation unknown/offline are warnings, every other status is fatal, and an empty status list on failure is fatal.
    const X509ChainStatusFlags warnings = X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;
    bool passed = built ||
        (chain.ChainStatus.Length > 0 && chain.ChainStatus.All(s => (s.Status & ~warnings) == 0));
    Console.WriteLine($"   => {(passed ? "PASS" : "FAIL")}");
    Console.WriteLine();
    return (name, passed);
}

(string, bool) VerifyCert(string name, bool supplyIntermediate)
{
    Console.WriteLine($"== {name}");
    string prefix = $"/{Guid.NewGuid():N}";
    using var hierarchy = Hierarchy.Create(server, prefix);
    server.ResetCounts();

    string dir = Directory.CreateTempSubdirectory("signing-repro").FullName;
    try
    {
        string leafPath = Path.Combine(dir, "leaf.cer");
        string intermediatePath = Path.Combine(dir, "intermediate.cer");
        string rootPath = Path.Combine(dir, "root.cer");
        File.WriteAllBytes(leafPath, hierarchy.Leaf.RawData);
        File.WriteAllBytes(intermediatePath, hierarchy.Intermediate.RawData);
        File.WriteAllBytes(rootPath, hierarchy.Root.RawData);

        // Leaf first; additional -c certificates are available as intermediates. -r anchors trust to this root only.
        var startInfo = new ProcessStartInfo("/usr/bin/security") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string arg in (string[])["verify-cert", "-c", leafPath])
        {
            startInfo.ArgumentList.Add(arg);
        }
        if (supplyIntermediate)
        {
            startInfo.ArgumentList.Add("-c");
            startInfo.ArgumentList.Add(intermediatePath);
        }
        foreach (string arg in (string[])["-r", rootPath, "-p", "basic"])
        {
            startInfo.ArgumentList.Add(arg);
        }

        Console.WriteLine($"   security {string.Join(' ', startInfo.ArgumentList)}");
        using Process process = Process.Start(startInfo)!;
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        foreach (string line in (stdout.Result + stderr.Result).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            Console.WriteLine($"   {line.TrimEnd()}");
        }
        Console.WriteLine($"   exit code = {process.ExitCode}");
        foreach (var (path, count) in server.GetCounts())
        {
            Console.WriteLine($"   HTTP {path.Replace(prefix, "")}: {count}");
        }

        bool passed = process.ExitCode == 0;
        Console.WriteLine($"   => {(passed ? "PASS" : "FAIL")}");
        Console.WriteLine();
        return (name, passed);
    }
    finally
    {
        Directory.Delete(dir, recursive: true);
    }
}

sealed class Hierarchy : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Intermediate { get; init; }
    public required X509Certificate2 Leaf { get; init; }

    public static Hierarchy Create(LoopbackHttpServer server, string prefix)
    {
        // NuGet's IssueCertificateOptions defaults: valid from now for 2 hours, RSA 2048, SHA-256.
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddHours(2);
        string id = Guid.NewGuid().ToString("N")[..8];

        using RSA rootKey = RSA.Create(2048);
        var rootRequest = NewRequest($"CN=Repro Root ({id}),O=NuGet,L=Redmond,S=WA,C=US", rootKey);
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, critical: false));
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        X509Certificate2 root = rootRequest.Create(
            rootRequest.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            notBefore, notAfter, RandomNumberGenerator.GetBytes(16));

        using RSA intermediateKey = RSA.Create(2048);
        var intermediateRequest = NewRequest($"CN=Repro Intermediate ({id}),O=NuGet,L=Redmond,S=WA,C=US", intermediateKey);
        intermediateRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            [server.Url($"{prefix}/root/ocsp")], [server.Url($"{prefix}/root.cer")]));
        intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, critical: false));
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        X509Certificate2 intermediate = intermediateRequest.Create(
            root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            notBefore, notAfter, RandomNumberGenerator.GetBytes(16));

        using RSA leafKey = RSA.Create(2048);
        var leafRequest = NewRequest($"CN=Repro Timestamp Service ({id}),O=NuGet,L=Redmond,S=WA,C=US", leafKey);
        leafRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            [server.Url($"{prefix}/intermediate/ocsp")], [server.Url($"{prefix}/intermediate.cer")]));
        leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intermediate, true, true));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, critical: false));
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(Oids.TimestampingEku)], critical: true));
        X509Certificate2 leaf = leafRequest.Create(
            intermediate.SubjectName, X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1),
            notBefore, notAfter, RandomNumberGenerator.GetBytes(16));

        server.Serve($"{prefix}/root.cer", root.RawData);
        server.Serve($"{prefix}/intermediate.cer", intermediate.RawData);

        return new Hierarchy { Root = root, Intermediate = intermediate, Leaf = leaf };
    }

    static CertificateRequest NewRequest(string subject, RSA key) =>
        new(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        Leaf.Dispose();
    }
}

// Minimal HTTP/1.1 server on 127.0.0.1 (like NuGet's SigningTestServer) to serve AIA caIssuers certificates.
// OCSP requests get 404, which chain building reports as RevocationStatusUnknown/OfflineRevocation (warnings to NuGet).
sealed class LoopbackHttpServer : IDisposable
{
    readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    readonly ConcurrentDictionary<string, byte[]> _files = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentDictionary<string, int> _counts = new(StringComparer.OrdinalIgnoreCase);
    readonly CancellationTokenSource _stop = new();
    readonly Task _loop;

    public LoopbackHttpServer()
    {
        _listener.Start();
        _loop = AcceptLoopAsync();
    }

    public string Url(string path) => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}{path}";

    public void Serve(string path, byte[] content) => _files[path] = content;

    public void ResetCounts() => _counts.Clear();

    public IEnumerable<(string, int)> GetCounts() => _counts.OrderBy(p => p.Key).Select(p => (p.Key, p.Value));

    async Task AcceptLoopAsync()
    {
        try
        {
            while (true)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = HandleAsync(client);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                var reader = new StreamReader(stream, Encoding.Latin1, false, 1, leaveOpen: true);
                string requestLine = await reader.ReadLineAsync() ?? "";
                int contentLength = 0;
                string? line;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync()))
                {
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    {
                        contentLength = int.Parse(line["Content-Length:".Length..].Trim());
                    }
                }
                // Drain the request body (OCSP POSTs) before replying.
                for (int i = 0; i < contentLength; i++)
                {
                    reader.Read();
                }

                string[] parts = requestLine.Split(' ');
                string method = parts.Length > 0 ? parts[0] : "";
                string path = parts.Length > 1 ? parts[1] : "";
                _counts.AddOrUpdate($"{method} {path}", 1, (_, c) => c + 1);

                byte[] body = method == "GET" && _files.TryGetValue(path, out byte[]? file) ? file : [];
                string head = body.Length > 0
                    ? $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"
                    : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
                await stream.WriteAsync(body);
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        try { _loop.Wait(); } catch (AggregateException) { }
        _stop.Dispose();
    }
}

static class Oids
{
    public const string TimestampingEku = "1.3.6.1.5.5.7.3.8";
}
