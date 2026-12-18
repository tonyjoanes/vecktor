using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using Vektor.Cli;
using Vektor.Cli.Tools;
using Xunit;

namespace Vektor.Cli.Tests;

internal sealed class FakeDownloader(byte[] content) : IDownloader
{
    public List<string> Urls { get; } = new();
    public Task DownloadAsync(string url, string destination, long maxBytes, CancellationToken ct)
    {
        Urls.Add(url);
        File.WriteAllBytes(destination, content);
        return Task.CompletedTask;
    }
}

public sealed class ToolsTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "vektor-tools-" + Guid.NewGuid().ToString("N"));
    private readonly StringWriter _out = new();
    private readonly StringWriter _err = new();
    private static readonly byte[] Binary = "#!/bin/sh\necho 1.2.3\n"u8.ToArray();

    public ToolsTests() => Directory.CreateDirectory(_root);
    public void Dispose() { try { Directory.Delete(_root, true); } catch (IOException) { } }

    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    private static byte[] TarGz(string member, byte[] data, string? other = null)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        using (var tar = new TarWriter(gz, leaveOpen: true))
        {
            if (other is not null) tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, other) { DataStream = new MemoryStream(new byte[] { 1 }) });
            tar.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, member) { DataStream = new MemoryStream(data) });
        }
        return ms.ToArray();
    }

    private static byte[] Zip(string member, byte[] data)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        using (var s = zip.CreateEntry(member).Open()) s.Write(data);
        return ms.ToArray();
    }

    private ToolEntry Pinned(string archive, string sha, string url = "https://github.com/x/y/releases/download/v1/tool", string? member = null) =>
        new("gitleaks", "gitleaks", "1.2.3",
            new Dictionary<string, ToolAsset> { ["linux-x64"] = new(url, sha, archive, member) });

    private ToolInstaller Installer(byte[] download) => new(new ToolCache(_root), new FakeDownloader(download));

    [Fact]
    public async Task Installs_a_raw_binary_whose_hash_matches()
    {
        var path = await Installer(Binary).InstallAsync(Pinned("none", Sha(Binary)), "linux-x64", false, default);
        Assert.Equal(Binary, await File.ReadAllBytesAsync(path));
        Assert.Equal(Path.Combine(_root, "gitleaks", "1.2.3", ToolCache.ExecutableName("gitleaks")), path);
    }

    [Fact]
    public async Task Refuses_a_download_whose_hash_differs_and_installs_nothing()
    {
        var ex = await Assert.ThrowsAsync<InstallException>(() =>
            Installer(Binary).InstallAsync(Pinned("none", new string('a', 64)), "linux-x64", false, default));
        Assert.Contains("does not match", ex.Message);
        Assert.False(Directory.Exists(Path.Combine(_root, "gitleaks")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("TODO")]
    [InlineData("abc123")]
    public async Task Refuses_assets_without_a_valid_pinned_hash(string sha)
    {
        var downloader = new FakeDownloader(Binary);
        var ex = await Assert.ThrowsAsync<InstallException>(() =>
            new ToolInstaller(new ToolCache(_root), downloader).InstallAsync(Pinned("none", sha), "linux-x64", false, default));
        Assert.Contains("no valid SHA-256", ex.Message);
        Assert.Empty(downloader.Urls); // never even downloaded
    }

    [Theory]
    [InlineData("http://github.com/x/y/tool")]
    [InlineData("https://evil.example.com/tool")]
    [InlineData("ftp://github.com/tool")]
    public async Task Refuses_urls_outside_https_github(string url)
    {
        var downloader = new FakeDownloader(Binary);
        await Assert.ThrowsAsync<InstallException>(() =>
            new ToolInstaller(new ToolCache(_root), downloader).InstallAsync(Pinned("none", Sha(Binary), url), "linux-x64", false, default));
        Assert.Empty(downloader.Urls);
    }

    [Fact]
    public async Task Reports_a_platform_with_no_build()
    {
        var ex = await Assert.ThrowsAsync<InstallException>(() =>
            Installer(Binary).InstallAsync(Pinned("none", Sha(Binary)), "osx-arm64", false, default));
        Assert.Contains("osx-arm64", ex.Message);
    }

    [Fact]
    public async Task Extracts_the_named_member_from_a_tar_gz()
    {
        var archive = TarGz(ToolCache.ExecutableName("gitleaks"), Binary, other: "README.md");
        var path = await Installer(archive).InstallAsync(Pinned("tar.gz", Sha(archive)), "linux-x64", false, default);
        Assert.Equal(Binary, await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task Extracts_the_named_member_from_a_zip()
    {
        var archive = Zip(ToolCache.ExecutableName("gitleaks"), Binary);
        var path = await Installer(archive).InstallAsync(Pinned("zip", Sha(archive)), "linux-x64", false, default);
        Assert.Equal(Binary, await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task A_traversing_archive_entry_name_cannot_place_files_elsewhere()
    {
        // The only entry has a hostile name; it must be ignored, and nothing is written outside the cache.
        var archive = TarGz("../../escape", Binary);
        await Assert.ThrowsAsync<InstallException>(() =>
            Installer(archive).InstallAsync(Pinned("tar.gz", Sha(archive)), "linux-x64", false, default));
        Assert.False(File.Exists(Path.Combine(_root, "..", "..", "escape")));
    }

    [Fact]
    public async Task Skips_the_download_when_already_installed_unless_forced()
    {
        var downloader = new FakeDownloader(Binary);
        var installer = new ToolInstaller(new ToolCache(_root), downloader);
        var entry = Pinned("none", Sha(Binary));
        await installer.InstallAsync(entry, "linux-x64", false, default);
        await installer.InstallAsync(entry, "linux-x64", false, default);
        Assert.Single(downloader.Urls);
        await installer.InstallAsync(entry, "linux-x64", true, default);
        Assert.Equal(2, downloader.Urls.Count);
    }

    [Fact]
    public void Manifest_names_cannot_escape_the_cache()
    {
        var cache = new ToolCache(_root);
        Assert.Throws<InvalidDataException>(() => cache.PathFor("../evil", "1", "x"));
        Assert.Throws<InvalidDataException>(() => cache.PathFor("ok", "..", "x"));
    }

    [Fact]
    public void Cache_finds_the_newest_installed_version()
    {
        foreach (var v in new[] { "1.9.0", "1.10.0", "1.2.0" })
        {
            var p = new ToolCache(_root).PathFor("gitleaks", v, "gitleaks");
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, "x");
        }
        Assert.Contains("1.10.0", new ToolCache(_root).Find("gitleaks", "gitleaks"));
    }

    [Fact]
    public void Locator_prefers_override_then_path_then_cache()
    {
        var cache = new ToolCache(_root);
        var cached = cache.PathFor("gitleaks", "1.0.0", "gitleaks");
        Directory.CreateDirectory(Path.GetDirectoryName(cached)!);
        File.WriteAllText(cached, "x");

        Assert.Equal(cached, new CachedToolLocator(new FakeLocator(), cache, ToolsCommand.ManifestNameFor).Find("gitleaks", null));
        Assert.Equal("/fake/bin/gitleaks", new CachedToolLocator(new FakeLocator("gitleaks"), cache, ToolsCommand.ManifestNameFor).Find("gitleaks", null));
        Assert.Null(new CachedToolLocator(new FakeLocator(), cache, ToolsCommand.ManifestNameFor).Find("semgrep", null));
        // An explicit path that doesn't exist must not silently fall back to something else.
        Assert.Null(new CachedToolLocator(new PathToolLocator(), cache, ToolsCommand.ManifestNameFor).Find("gitleaks", "/no/such/file"));
    }

    [Fact]
    public void Manifest_parses_assets()
    {
        var m = ToolManifest.Parse("""{"tools":{"gitleaks":{"version":"8.1.0","assets":{"linux-x64":{"url":"https://github.com/a","sha256":"ab","archive":"tar.gz","member":"gitleaks"}}}}}""");
        var t = m.Tools["gitleaks"];
        Assert.Equal("8.1.0", t.Version);
        Assert.Equal("tar.gz", t.Assets["linux-x64"].Archive);
        Assert.Empty(ToolManifest.Parse("{}").Tools);
    }

    [Fact]
    public async Task Install_command_installs_what_the_manifest_pins()
    {
        var manifest = ToolManifest.Parse("""{"tools":{"gitleaks":{"version":"1.2.3","assets":{"linux-x64":{"url":"https://github.com/a/b","sha256":"SHA","archive":"none"}}}}}""".Replace("SHA", Sha(Binary)));
        var services = new ToolServices(manifest, new ToolCache(_root), new FakeDownloader(Binary), "linux-x64");
        var code = await Vektor.Cli.Entry.RunAsync(new[] { "tools", "install", "gitleaks" }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, tools: services);
        Assert.Equal(0, code);
        Assert.Contains("gitleaks 1.2.3", _out.ToString());
        Assert.NotNull(new ToolCache(_root).Find("gitleaks", "gitleaks"));
    }

    [Fact]
    public async Task Install_command_fails_clearly_with_an_empty_manifest()
    {
        var services = new ToolServices(ToolManifest.Empty, new ToolCache(_root), new FakeDownloader(Binary), "linux-x64");
        var code = await Vektor.Cli.Entry.RunAsync(new[] { "tools", "install", "osv" }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, tools: services);
        Assert.Equal(ExitCodes.ToolFailure, code);
        Assert.Contains("pin-tools.sh", _err.ToString());
    }

    [Fact]
    public async Task Install_command_does_not_install_semgrep_but_says_how()
    {
        var services = new ToolServices(ToolManifest.Empty, new ToolCache(_root), new FakeDownloader(Binary), "linux-x64");
        var code = await Vektor.Cli.Entry.RunAsync(new[] { "tools", "install", "semgrep" }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, tools: services);
        Assert.Equal(0, code);
        Assert.Contains("pipx install semgrep", _out.ToString());
    }

    [Fact]
    public async Task Doctor_reports_found_and_missing_tools()
    {
        var services = new ToolServices(ToolManifest.Empty, new ToolCache(_root), new FakeDownloader(Binary), "linux-x64");
        var runner = new FakeRunner(_ => new ProcessResult(0, "gitleaks version 8.0.0", ""));
        var code = await Vektor.Cli.Entry.RunAsync(new[] { "doctor" }, _out, _err, runner, new FakeLocator("gitleaks"), "/none", false, tools: services);
        Assert.Equal(0, code);
        var text = _out.ToString();
        Assert.Contains("✓ Gitleaks", text);
        Assert.Contains("gitleaks version 8.0.0", text);
        Assert.Contains("✗ OSV-Scanner", text);
        Assert.Contains("vektor tools install osv", text);
        Assert.Contains("pipx install semgrep", text);
    }

    [Fact]
    public async Task Unknown_tool_name_is_a_usage_error()
    {
        var services = new ToolServices(ToolManifest.Empty, new ToolCache(_root), new FakeDownloader(Binary), "linux-x64");
        var code = await Vektor.Cli.Entry.RunAsync(new[] { "tools", "install", "nope" }, _out, _err, new FakeRunner(_ => new ProcessResult(0, "", "")), new FakeLocator(), "/none", false, tools: services);
        Assert.Equal(ExitCodes.Usage, code);
    }
}
