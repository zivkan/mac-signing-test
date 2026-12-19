# macOS signing chain repro

Minimal reproduction for
[NuGet.Client's macOS signing test failures](https://github.com/NuGet/NuGet.Client/actions/runs/50386738169/job/155453723243)
("Certificate chain validation failed"), which started when GitHub's Intel
runner moved from macOS 15.7.9 to 15.8.3.

It's a .NET 11 console app with no `PackageReference`s. It doesn't modify the
keychain. Run it locally with `dotnet run --project SigningRepro.csproj`, or use
the **macOS signing repro** workflow, which runs on Intel and Arm macOS 15, plus
Ubuntu as a control.

## What it does

The app recreates the certificates used by NuGet's signing tests: a root CA, an
intermediate CA, and a timestamp-service leaf. Extensions, two-hour validity,
RSA 2048 and SHA-256 all match NuGet. The leaf and intermediate have AIA
`caIssuers` and OCSP URLs on a `127.0.0.1` HTTP server, as in NuGet's
`SigningTestServer`. The server serves the CA certificates and returns 404 for
OCSP.

It then builds the leaf's chain using the same policy as NuGet's
`CertificateChainUtility.GetCertificateChain` for timestamps:

- The root is trusted with `CustomRootTrust`.
- Only the leaf is in `ExtraStore`, because the timestamp CMS uses `EndCertOnly`.
- The application policy requires the timestamping EKU.
- Revocation is `Online` with `ExcludeRoot`.

NuGet's pass/fail rule applies: only `RevocationStatusUnknown` and
`OfflineRevocation` are tolerated. Three variants each change one factor to
isolate the cause. Each scenario uses a fresh hierarchy and URLs, so OS caches
can't leak between scenarios.

| # | Variant | Tests theory |
|---|---------|--------------|
| 1 | NuGet's policy, unchanged | Reproduces the failure |
| 2 | Intermediate supplied in `ExtraStore` | Fetching the AIA intermediate over loopback fails |
| 3 | No timestamping EKU application policy | EKU checks are stricter (intermediate has no EKU) |
| 4 | Revocation checking disabled | Revocation handling changed |
| 5 | macOS only: `security verify-cert` with the leaf only | Same failure without .NET building the chain |
| 6 | macOS only: `security verify-cert` with the intermediate supplied | Control for 5 |

The process exits 1 if scenario 1 fails (reproduced) and 0 otherwise. Logs show
chain and element statuses, plus each HTTP request the OS made.

On Linux, .NET's OpenSSL backend downloads AIA intermediates itself. On macOS,
.NET passes chain building, including any downloads, to Apple's `SecTrust`.
Scenarios 5 and 6 run Apple's `security` tool against the same certificates and
server, which separates .NET behavior from macOS behavior.

## Known difference from NuGet

NuGet's test server returns real OCSP responses. Here OCSP returns 404, which
NuGet's rule treats as a warning.
