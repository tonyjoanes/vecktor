using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Vektor.Cli.Tools;

internal interface IDownloader
{
    /// <summary>Downloads a URL to a file; implementations must refuse anything larger than <paramref name="maxBytes"/>.</summary>
    Task DownloadAsync(string url, string destination, long maxBytes, CancellationToken ct);
}

internal sealed class HttpDownloader : IDownloader
{
    public async Task DownloadAsync(string url, string destination, long maxBytes, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("vektor-tools");
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > maxBytes) throw new InvalidDataException("The download is larger than allowed.");

        await using var source = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var target = File.Create(destination);
        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await source.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes) throw new InvalidDataException("The download is larger than allowed.");
            await target.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }
}

internal sealed class InstallException(string message) : Exception(message);

internal sealed class ToolInstaller(ToolCache cache, IDownloader downloader)
{
    private const long MaxDownloadBytes = 300L * 1024 * 1024;

    /// <summary>Downloads, verifies and unpacks one tool for <paramref name="platform"/>. Returns the installed executable.</summary>
    public async Task<string> InstallAsync(ToolEntry tool, string platform, bool force, CancellationToken ct)
    {
        if (!tool.Assets.TryGetValue(platform, out var asset))
            throw new InstallException($"{tool.Name} {tool.Version} has no pinned download for {platform}.");
        if (!IsSha256(asset.Sha256))
            throw new InstallException($"{tool.Name} {tool.Version} ({platform}) has no valid SHA-256 pinned, so it will not be downloaded. Pin it with build/pin-tools.sh.");
        if (!Uri.TryCreate(asset.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase))
            throw new InstallException($"{tool.Name}: only https://github.com/ release URLs are allowed (got '{asset.Url}').");

        var destination = cache.PathFor(tool.Name, tool.Version, tool.Executable);
        if (File.Exists(destination) && !force) return destination;

        var temp = Path.Combine(Path.GetTempPath(), "vektor-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var downloaded = Path.Combine(temp, "download");
            await downloader.DownloadAsync(asset.Url, downloaded, MaxDownloadBytes, ct).ConfigureAwait(false);

            var actual = await HashAsync(downloaded, ct).ConfigureAwait(false);
            if (!actual.Equals(asset.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InstallException($"{tool.Name}: the download's SHA-256 ({actual}) does not match the pinned value. Nothing was installed.");

            var unpacked = Path.Combine(temp, "tool");
            await UnpackAsync(downloaded, asset, tool, unpacked, ct).ConfigureAwait(false);

            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Move(unpacked, destination, overwrite: true);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(destination, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                                                  UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            return destination;
        }
        finally
        {
            try { Directory.Delete(temp, recursive: true); } catch (IOException) { /* best effort */ }
        }
    }

    // Only the one named member is read, and it is written to a path we choose, so archive entry names can't
    // place files anywhere else.
    private static async Task UnpackAsync(string archivePath, ToolAsset asset, ToolEntry tool, string output, CancellationToken ct)
    {
        var member = asset.Member ?? ToolCache.ExecutableName(tool.Executable);
        switch (asset.Archive.ToLowerInvariant())
        {
            case "none":
                File.Move(archivePath, output);
                return;
            case "zip":
            {
                using var zip = ZipFile.OpenRead(archivePath);
                var entry = zip.Entries.FirstOrDefault(e => e.FullName == member)
                    ?? throw new InstallException($"{tool.Name}: '{member}' not found in the downloaded archive.");
                await using var source = entry.Open();
                await using var target = File.Create(output);
                await source.CopyToAsync(target, ct).ConfigureAwait(false);
                return;
            }
            case "tar.gz":
            {
                await using var file = File.OpenRead(archivePath);
                await using var gzip = new GZipStream(file, CompressionMode.Decompress);
                await using var reader = new TarReader(gzip);
                TarEntry? entry;
                while ((entry = await reader.GetNextEntryAsync(cancellationToken: ct).ConfigureAwait(false)) is not null)
                {
                    if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.Name != member || entry.DataStream is null) continue;
                    await using var target = File.Create(output);
                    await entry.DataStream.CopyToAsync(target, ct).ConfigureAwait(false);
                    return;
                }
                throw new InstallException($"{tool.Name}: '{member}' not found in the downloaded archive.");
            }
            default:
                throw new InstallException($"{tool.Name}: unknown archive type '{asset.Archive}'.");
        }
    }

    internal static async Task<string> HashAsync(string path, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false)).ToLowerInvariant();
    }

    internal static bool IsSha256(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);
}
