using NetworkChecker.Core.Net;
using NetworkChecker.TestKit;
using Xunit;

namespace NetworkChecker.Core.Tests;

/// <summary>Версия берётся из сборки: клиент запросов и отчёт называют одно и то же число.</summary>
public class AppInfoTests
{
    [Fact]
    public void Version_matches_assembly()
    {
        Assert.Equal(typeof(AppInfo).Assembly.GetName().Version!.ToString(3), AppInfo.Version);
    }

    [Fact]
    public void Http_client_reports_application_version()
    {
        using var http = new HttpProbe();

        Assert.StartsWith($"NetworkChecker/{AppInfo.Version} ", http.UserAgent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Run_records_application_version()
    {
        var runner = new CheckRunner([], FakePlatformProbe.Clean());

        var result = await runner.RunAsync(Sample.Options(), privacyMode: false, CancellationToken.None);

        Assert.Equal(AppInfo.Version, result.Environment.AppVersion);
    }
}
