using System.Collections.Concurrent;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// Mirrors the certificates and chain policy used by NuGet.Client's signing tests:
// test/TestUtilities/Microsoft.Internal.NuGet.Testing.SignedPackages (CertificateAuthority, TimestampService)
// src/NuGet.Core/NuGet.Packaging/Signing/Utility/CertificateChainUtility.cs (GetCertificateChain)

// Listening on all interfaces lets the LAN-IP scenario work; on Windows that would trigger a firewall prompt.
using var server = new HttpServer(OperatingSystem.IsWindows() ? IPAddress.Loopback : IPAddress.Any);
string? lanIp = OperatingSystem.IsWindows() ? null : GetLanIPv4();

Console.WriteLine($"{RuntimeInformation.OSDescription}; {RuntimeInformation.OSArchitecture}; {RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"Non-loopback IPv4 address: {lanIp ?? "(not used)"}");
Console.WriteLine();

// Each scenario uses a brand-new hierarchy and URLs so OS-level AIA caches can't influence later scenarios.
var results = new List<(string Name, bool Passed)>
{
    Run("1. NuGet timestamp validation (intermediate via AIA only, EKU policy, online revocation)",
        "127.0.0.1", supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.Online),
    Run("2. As 1, but intermediate supplied in ExtraStore",
        "127.0.0.1", supplyIntermediate: true, applicationPolicy: true, X509RevocationMode.Online),
    Run("3. As 1, but without timestamping EKU application policy",
        "127.0.0.1", supplyIntermediate: false, applicationPolicy: false, X509RevocationMode.Online),
    Run("4. As 1, but revocation checking disabled",
        "127.0.0.1", supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.NoCheck),
    Run("5. As 1, but AIA URLs use http://localhost",
        "localhost", supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.Online),
};

if (lanIp is not null)
{
    results.Add(Run($"6. As 1, but AIA URLs use the non-loopback address http://{lanIp}",
        lanIp, supplyIntermediate: false, applicationPolicy: true, X509RevocationMode.Online));
}

// Cross-check with Apple's own tool, so .NET isn't involved in building the chain.
if (OperatingSystem.IsMacOS())
{
    results.Add(VerifyCert("7. `security verify-cert -p basic`, intermediate via AIA only", "127.0.0.1", supplyIntermediate: false, "basic"));
    results.Add(VerifyCert("8. `security verify-cert -p basic`, intermediate supplied", "127.0.0.1", supplyIntermediate: true, "basic"));
    // Apple enables AIA fetching by default only for the SSL policy. The leaf lacks the server auth EKU,
    // so this fails regardless; the HTTP request log shows whether macOS attempted a download.
    results.Add(VerifyCert("9. `security verify-cert -p ssl`, intermediate via AIA only (check HTTP log)", "127.0.0.1", supplyIntermediate: false, "ssl"));
    if (lanIp is not null)
    {
        results.Add(VerifyCert($"10. `security verify-cert -p basic`, AIA URLs use http://{lanIp}", lanIp, supplyIntermediate: false, "basic"));
    }
}

results.AddRange(await PublicTimestampScenariosAsync());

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

(string, bool) Run(string name, string host, bool supplyIntermediate, bool applicationPolicy, X509RevocationMode revocationMode)
{
    Console.WriteLine($"== {name}");
    using var hierarchy = Hierarchy.Create(server, host);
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

    Console.WriteLine($"   leaf caIssuers: {hierarchy.IntermediateUrl}");
    bool built = chain.Build(hierarchy.Leaf);
    PrintChain(chain, built);
    PrintHttpLog(hierarchy.Prefix);

    // Same decision as NuGet's CertificateChainUtility.GetCertificateChain for timestamp certificates:
    // revocation unknown/offline are warnings, every other status is fatal, and an empty status list on failure is fatal.
    const X509ChainStatusFlags warnings = X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;
    bool passed = built ||
        (chain.ChainStatus.Length > 0 && chain.ChainStatus.All(s => (s.Status & ~warnings) == 0));
    return Result(name, passed);
}

(string, bool) VerifyCert(string name, string host, bool supplyIntermediate, string policy)
{
    Console.WriteLine($"== {name}");
    using var hierarchy = Hierarchy.Create(server, host);
    server.ResetCounts();

    string dir = Directory.CreateTempSubdirectory("signing-repro").FullName;
    try
    {
        string leafPath = WriteCert(dir, "leaf.cer", hierarchy.Leaf);
        string rootPath = WriteCert(dir, "root.cer", hierarchy.Root);

        // Leaf first; additional -c certificates are available as intermediates. -r anchors trust to this root only.
        List<string> args = ["verify-cert", "-c", leafPath];
        if (supplyIntermediate)
        {
            args.AddRange(["-c", WriteCert(dir, "intermediate.cer", hierarchy.Intermediate)]);
        }
        args.AddRange(["-r", rootPath, "-p", policy]);

        Console.WriteLine($"   leaf caIssuers: {hierarchy.IntermediateUrl}");
        int exitCode = RunSecurity(args);
        PrintHttpLog(hierarchy.Prefix);
        return Result(name, exitCode == 0);
    }
    finally
    {
        Directory.Delete(dir, recursive: true);
    }
}

// A real timestamp certificate from DigiCert, whose intermediate is only available from a public AIA URL.
// The no-network controls run first, because a successful download would be cached by the OS.
async Task<List<(string, bool)>> PublicTimestampScenariosAsync()
{
    const string tsa = "http://timestamp.digicert.com";
    Console.WriteLine($"== Public timestamp certificate from {tsa}");
    X509Certificate2 leaf;
    try
    {
        leaf = await GetTimestampSignerCertificateAsync(tsa);
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AsnContentException or InvalidOperationException)
    {
        Console.WriteLine($"   Skipped: couldn't get a timestamp certificate: {ex.Message}");
        Console.WriteLine();
        return [];
    }

    using (leaf)
    {
        Console.WriteLine($"   subject: {leaf.Subject}");
        Console.WriteLine($"   issuer:  {leaf.Issuer}");
        foreach (string uri in leaf.Extensions.OfType<X509AuthorityInformationAccessExtension>().SelectMany(e => e.EnumerateCAIssuersUris()))
        {
            Console.WriteLine($"   caIssuers: {uri}");
        }
        Console.WriteLine();

        var results = new List<(string, bool)>
        {
            BuildPublic("11. Public timestamp leaf, .NET, downloads disabled (control: issuer isn't available locally)", leaf, allowDownloads: false),
        };

        if (OperatingSystem.IsMacOS())
        {
            Console.WriteLine("== 12. Public timestamp leaf, `security verify-cert -L -p basic` (control: local certificates only)");
            string dir = Directory.CreateTempSubdirectory("signing-repro").FullName;
            try
            {
                int exitCode = RunSecurity(["verify-cert", "-L", "-c", WriteCert(dir, "leaf.cer", leaf), "-p", "basic"]);
                results.Add(Result("12. Public timestamp leaf, `security verify-cert -L -p basic` (control)", exitCode == 0));
            }
            finally
            {
                Directory.Delete(dir, recursive: true);
            }
        }

        results.Add(BuildPublic("13. Public timestamp leaf, .NET, downloads enabled", leaf, allowDownloads: true));
        return results;
    }
}

(string, bool) BuildPublic(string name, X509Certificate2 leaf, bool allowDownloads)
{
    Console.WriteLine($"== {name}");
    using var chain = new X509Chain();
    chain.ChainPolicy.ApplicationPolicy.Add(new Oid(Oids.TimestampingEku));
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    chain.ChainPolicy.DisableCertificateDownloads = !allowDownloads;
    bool built = chain.Build(leaf);
    PrintChain(chain, built);
    return Result(name, built);
}

static async Task<X509Certificate2> GetTimestampSignerCertificateAsync(string tsaUrl)
{
    // RFC 3161 TimeStampReq with certReq = true, so the response includes the signer's certificate.
    var writer = new AsnWriter(AsnEncodingRules.DER);
    using (writer.PushSequence())
    {
        writer.WriteInteger(1);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); // SHA-256
                writer.WriteNull();
            }
            writer.WriteOctetString(SHA256.HashData("signing repro"u8));
        }
        writer.WriteInteger(RandomNumberGenerator.GetInt32(int.MaxValue));
        writer.WriteBoolean(true);
    }

    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    using var content = new ByteArrayContent(writer.Encode());
    content.Headers.ContentType = new("application/timestamp-query");
    using HttpResponseMessage response = await http.PostAsync(tsaUrl, content);
    response.EnsureSuccessStatusCode();
    byte[] body = await response.Content.ReadAsByteArrayAsync();

    // TimeStampResp { status, timeStampToken ContentInfo { contentType, [0] SignedData { ..., [0] certificates } } }
    AsnReader timeStampResp = new AsnReader(body, AsnEncodingRules.BER).ReadSequence();
    timeStampResp.ReadSequence();
    AsnReader contentInfo = timeStampResp.ReadSequence();
    contentInfo.ReadObjectIdentifier();
    AsnReader signedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)).ReadSequence();
    signedData.ReadInteger();
    signedData.ReadSetOf();
    signedData.ReadSequence();
    AsnReader certificates = signedData.ReadSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));

    while (certificates.HasData)
    {
        X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(certificates.ReadEncodedValue().Span);
        bool isTimestampSigner = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == Oids.TimestampingEku));
        if (isTimestampSigner)
        {
            return certificate;
        }
        certificate.Dispose();
    }

    throw new InvalidOperationException("The timestamp response didn't include a timestamp signing certificate.");
}

static void PrintChain(X509Chain chain, bool built)
{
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
}

void PrintHttpLog(string prefix)
{
    var requests = server.GetCounts().ToList();
    if (requests.Count == 0)
    {
        Console.WriteLine("   HTTP requests received: none");
    }
    foreach (var (path, count) in requests)
    {
        Console.WriteLine($"   HTTP {path.Replace(prefix, "")}: {count}");
    }
}

static int RunSecurity(IEnumerable<string> args)
{
    var startInfo = new ProcessStartInfo("/usr/bin/security") { RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (string arg in args)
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
    return process.ExitCode;
}

static string WriteCert(string dir, string fileName, X509Certificate2 certificate)
{
    string path = Path.Combine(dir, fileName);
    File.WriteAllBytes(path, certificate.RawData);
    return path;
}

static (string, bool) Result(string name, bool passed)
{
    Console.WriteLine($"   => {(passed ? "PASS" : "FAIL")}");
    Console.WriteLine();
    return (name, passed);
}

static string? GetLanIPv4() =>
    NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses)
        .Select(a => a.Address)
        .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a) && !a.ToString().StartsWith("169.254."))
        ?.ToString();

static class Oids
{
    public const string TimestampingEku = "1.3.6.1.5.5.7.3.8";
}

sealed class Hierarchy : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Intermediate { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string Prefix { get; init; }
    public required string IntermediateUrl { get; init; }

    public static Hierarchy Create(HttpServer server, string host)
    {
        string prefix = $"/{Guid.NewGuid():N}";
        string Url(string path) => server.Url(host, prefix + path);

        // NuGet's IssueCertificateOptions defaults: valid from now for 2 hours, RSA 2048, SHA-256.
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddHours(2);
        string id = prefix[1..9];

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
            [Url("/root/ocsp")], [Url("/root.cer")]));
        intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, critical: false));
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        X509Certificate2 intermediate = intermediateRequest.Create(
            root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            notBefore, notAfter, RandomNumberGenerator.GetBytes(16));

        using RSA leafKey = RSA.Create(2048);
        var leafRequest = NewRequest($"CN=Repro Timestamp Service ({id}),O=NuGet,L=Redmond,S=WA,C=US", leafKey);
        leafRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            [Url("/intermediate/ocsp")], [Url("/intermediate.cer")]));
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

        return new Hierarchy
        {
            Root = root,
            Intermediate = intermediate,
            Leaf = leaf,
            Prefix = prefix,
            IntermediateUrl = Url("/intermediate.cer"),
        };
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

// Minimal HTTP/1.1 server (like NuGet's SigningTestServer) to serve AIA caIssuers certificates.
// OCSP requests get 404, which chain building reports as RevocationStatusUnknown/OfflineRevocation (warnings to NuGet).
sealed class HttpServer : IDisposable
{
    readonly TcpListener _listener;
    readonly ConcurrentDictionary<string, byte[]> _files = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentDictionary<string, int> _counts = new(StringComparer.OrdinalIgnoreCase);
    readonly CancellationTokenSource _stop = new();
    readonly Task _loop;

    public HttpServer(IPAddress address)
    {
        _listener = new TcpListener(address, 0);
        _listener.Start();
        _loop = AcceptLoopAsync();
    }

    public string Url(string host, string path) => $"http://{host}:{((IPEndPoint)_listener.LocalEndpoint).Port}{path}";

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
