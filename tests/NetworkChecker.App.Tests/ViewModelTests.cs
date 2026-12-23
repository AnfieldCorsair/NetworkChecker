using Avalonia.Headless.XUnit;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using NetworkChecker.App.Startup;
using NetworkChecker.App.ViewModels;
using NetworkChecker.Core.Options;
using NetworkChecker.Data;
using NetworkChecker.TestKit;
using Xunit;

namespace NetworkChecker.App.Tests;

/// <summary>Заглушка диалога сохранения: запоминает вызов, файлов не создаёт.</summary>
public sealed class FakeFileDialog : IFileDialogService
{
    public List<(string Name, int Size)> Saved { get; } = [];

    public Task<string?> SaveTextAsync(string suggestedName, string content, string extension, string description)
    {
        Saved.Add((suggestedName, content.Length));
        return Task.FromResult<string?>(@"C:\temp\" + suggestedName);
    }

    public Task<string?> SaveBytesAsync(string suggestedName, byte[] content, string extension, string description)
    {
        Saved.Add((suggestedName, content.Length));
        return Task.FromResult<string?>(@"C:\temp\" + suggestedName);
    }
}

public sealed class TempEnv : IDisposable
{
    public TempEnv()
    {
        Directory = Path.Combine(Path.GetTempPath(), "rkn-app-tests-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(Directory);
    }

    public string Directory { get; }

    public SettingsStore Store => new(Directory);

    public HistoryRepository History()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(Directory, "history.db")}")
            .Options;
        var factory = new PooledDbContextFactory<AppDbContext>(options);
        using (var db = factory.CreateDbContext()) db.Database.EnsureCreated();
        return new HistoryRepository(factory);
    }

    public void Dispose()
    {
        try { System.IO.Directory.Delete(Directory, true); } catch { }
    }
}

public class UiModeServiceTests
{
    [Fact]
    public void Simple_is_default_and_persists_choice()
    {
        using var env = new TempEnv();
        var ui = new UiOptions();
        var store = env.Store;
        var mode = new UiModeService(ui, store);

        Assert.True(mode.IsSimple);
        Assert.False(mode.IsPro);

        mode.IsPro = true;

        Assert.False(mode.IsSimple);
        Assert.True(ui.ProModeByDefault);
        Assert.Equal("Подробно", mode.ModeText);
        Assert.False(env.Store.Load().PrivacyMode);
        // настройка действительно сохранена в файл
        Assert.True(File.Exists(Path.Combine(env.Directory, "settings.json")));
    }

    [Fact]
    public void Pro_by_default_is_respected()
    {
        var mode = new UiModeService(new UiOptions { ProModeByDefault = true });
        Assert.True(mode.IsPro);
        Assert.Equal("Подробно", mode.ModeText);
    }
}

public class MainWindowViewModelTests
{
    private static MainWindowViewModel Build(TempEnv env, FakeFileDialog? files = null, RknOptions? options = null) =>
        TestHost.BuildMain(env, files, options);

    [AvaloniaFact]
    public void Navigation_switches_pages_and_marks_selection()
    {
        using var env = new TempEnv();
        var main = Build(env);

        main.NavigateCommand.Execute(main.NavItems[3]);

        Assert.Equal("История", main.CurrentPage.Title);
        Assert.True(main.NavItems[3].IsSelected);
        Assert.False(main.NavItems[0].IsSelected);
        Assert.Equal(8, main.NavItems.Count);
    }

    [AvaloniaFact]
    public void Version_line_comes_from_assembly()
    {
        using var env = new TempEnv();
        using var main = Build(env);

        var version = typeof(MainWindowViewModel).Assembly.GetName().Version!.ToString(3);
        Assert.StartsWith($"v{version} Legacy", main.VersionLine, StringComparison.Ordinal);
    }

    [AvaloniaFact]
    public void Mode_toggle_switches_between_simple_and_pro()
    {
        using var env = new TempEnv();
        var main = Build(env);

        main.SwitchModeCommand.Execute("pro");
        Assert.True(main.Mode.IsPro);

        main.SwitchModeCommand.Execute("simple");
        Assert.True(main.Mode.IsSimple);

        main.SwitchModeCommand.Execute(null);
        Assert.True(main.Mode.IsSimple);
    }

    [AvaloniaFact]
    public async Task Run_fills_plain_and_technical_views()
    {
        using var env = new TempEnv();
        var main = Build(env);
        var dashboard = (DashboardViewModel)main.Pages[0];

        await dashboard.RunCommand.ExecuteAsync(null);

        Assert.True(dashboard.HasResult);
        Assert.NotNull(dashboard.Verdict);
        Assert.NotEmpty(dashboard.Facts);
        Assert.NotEmpty(dashboard.PlainChecks);
        Assert.NotEmpty(dashboard.PlainHeadline);
        Assert.DoesNotContain("Проверка ещё не запускалась", dashboard.PlainHeadline);
    }

    [AvaloniaFact]
    public async Task Export_writes_selected_format()
    {
        using var env = new TempEnv();
        var files = new FakeFileDialog();
        var main = Build(env, files);
        var dashboard = (DashboardViewModel)main.Pages[0];
        await dashboard.RunCommand.ExecuteAsync(null);

        dashboard.SelectedFormat = dashboard.ExportFormats.Single(f => f.Extension == ".pdf");
        await dashboard.ExportReportCommand.ExecuteAsync(null);

        var (Name, Size) = Assert.Single(files.Saved);
        Assert.EndsWith(".pdf", Name);
        Assert.True(Size > 1000);
        Assert.Contains("сохранён", dashboard.SaveMessage);
    }

    [AvaloniaFact]
    public async Task Export_does_nothing_without_result()
    {
        using var env = new TempEnv();
        var files = new FakeFileDialog();
        var main = Build(env, files);
        var dashboard = (DashboardViewModel)main.Pages[0];

        Assert.False(dashboard.ExportReportCommand.CanExecute(null));
        await dashboard.ExportReportCommand.ExecuteAsync(null);

        Assert.Empty(files.Saved);
    }

    [AvaloniaFact]
    public async Task History_page_lists_saved_runs()
    {
        using var env = new TempEnv();
        var options = Sample.Options();
        options.SaveHistory = true;
        var main = Build(env, options: options);
        var dashboard = (DashboardViewModel)main.Pages[0];
        var history = (HistoryViewModel)main.Pages[3];

        await dashboard.RunCommand.ExecuteAsync(null);
        await history.RefreshCommand.ExecuteAsync(null);

        Assert.Single(history.Runs);
        history.Selected = history.Runs[0];
        Assert.True(history.HasDetail);
        Assert.NotEmpty(history.DetailChecks);
    }

    [AvaloniaFact]
    public async Task History_compares_selected_run_with_previous()
    {
        using var env = new TempEnv();
        var repository = env.History();
        var older = global::NetworkChecker.TestKit.Sample.CleanRun();
        var newer = global::NetworkChecker.TestKit.Sample.RichRun();
        await repository.SaveAsync(newer);
        await Task.Delay(30);
        await repository.SaveAsync(older);

        var main = Build(env);
        var history = (HistoryViewModel)main.Pages[3];
        await history.RefreshCommand.ExecuteAsync(null);
        Assert.Equal(2, history.Runs.Count);

        // Список отсортирован от новых к старым: первый — RichRun, второй — CleanRun.
        history.Selected = history.Runs[0];
        await history.CompareWithPreviousCommand.ExecuteAsync(null);

        Assert.True(history.HasComparison);
        Assert.NotEmpty(history.ComparisonRows);
        Assert.Contains("→", history.ComparisonHeadline);
        Assert.Contains(history.ComparisonRows, r => r.DirectionText is "больше сигналов" or "меньше сигналов");
        Assert.NotEmpty(history.ComparisonSummary);

        history.CloseComparisonCommand.Execute(null);
        Assert.False(history.HasComparison);
        Assert.Empty(history.ComparisonRows);
    }

    [AvaloniaFact]
    public async Task History_comparison_needs_two_runs()
    {
        using var env = new TempEnv();
        await env.History().SaveAsync(global::NetworkChecker.TestKit.Sample.CleanRun());

        var main = Build(env);
        var history = (HistoryViewModel)main.Pages[3];
        await history.RefreshCommand.ExecuteAsync(null);
        history.Selected = history.Runs[0];

        await history.CompareWithPreviousCommand.ExecuteAsync(null);

        Assert.True(history.HasComparison);
        Assert.Empty(history.ComparisonRows);
        Assert.Contains("Не с чем сравнивать", history.ComparisonSummary);
    }

    [AvaloniaFact]
    public void Main_window_disposes_pages()
    {
        using var env = new TempEnv();
        var main = Build(env);

        main.Dispose();

        // Повторный Dispose не должен падать (идемпотентность).
        main.Dispose();
    }

    [AvaloniaFact]
    public void Settings_roundtrip_updates_options()
    {
        using var env = new TempEnv();
        var main = Build(env);
        var settings = (SettingsViewModel)main.Pages[5];

        settings.Language = "en-US";
        settings.RequestTimeout = 17;
        settings.LocalProxyPorts = "1080, 8080, не-число, 70000";
        settings.GeoIpProviders = "https://a.test/\n\nhttps://b.test/";
        settings.SaveCommand.Execute(null);

        var store = env.Store;
        var loaded = store.Load();
        Assert.Equal(17, loaded.RequestTimeoutSeconds);
        Assert.Equal("en-US", store.Ui.Culture);
        Assert.Equal([1080, 8080], loaded.LocalProxyPorts);
        Assert.Equal(["https://a.test/", "https://b.test/"], loaded.GeoIpProviders);
    }

    [AvaloniaFact]
    public void Settings_reset_restores_defaults()
    {
        using var env = new TempEnv();
        var main = Build(env);
        var settings = (SettingsViewModel)main.Pages[5];
        settings.RequestTimeout = 44;
        settings.MaxParallelChecks = 11;

        settings.ResetToDefaultsCommand.Execute(null);

        Assert.Equal(8, settings.RequestTimeout);
        Assert.Equal(6, settings.MaxParallelChecks);
    }

    [AvaloniaFact]
    public void Guide_contains_sections_for_all_modules_and_modes()
    {
        var guide = new GuideViewModel();

        Assert.True(guide.Sections.Count >= 6);
        Assert.Contains(guide.Sections, s => s.Title.Contains("Прямые признаки"));
        Assert.Contains(guide.Sections, s => s.Title.Contains("Сеть"));
        Assert.All(guide.Sections, s => Assert.NotEmpty(s.Items));

        var section = guide.Sections[0];
        var wasExpanded = section.IsExpanded;
        guide.ToggleSectionCommand.Execute(section);
        Assert.NotEqual(wasExpanded, section.IsExpanded);
    }

    [Fact]
    public void Export_formats_catalog_is_complete()
    {
        Assert.Equal(7, ExportFormatOption.All.Count);
        Assert.Contains(ExportFormatOption.All, f => f.Extension == ".xlsx");
        Assert.All(ExportFormatOption.All, f => Assert.Contains("—", f.Display));
    }
}

public class NetworkOfflineTests
{
    [AvaloniaFact]
    public async Task Diagnostics_and_trace_do_not_run_offline()
    {
        using var env = new TempEnv();
        var main = TestHost.BuildMain(env);
        var network = Assert.IsType<NetworkViewModel>(main.Pages[1]);
        await network.RunDiagnosticsCommand.ExecuteAsync(null);
        await network.RunTraceCommand.ExecuteAsync(null);
        Assert.Contains("офлайн", network.StatusLine, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("офлайн", network.TraceStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(network.Latency);
        Assert.Empty(network.Hops);
    }
}

public class LocalizationTests
{
    [Theory]
    [InlineData("Сеть", "en-US", "Network")]
    [InlineData("Прямые признаки", "en-US", "Direct indicators")]
    [InlineData("Чисто", "en-US", "Clean")]
    [InlineData("Сеть", "ru-RU", "Сеть")]
    [InlineData("неизвестная строка", "en-US", "неизвестная строка")]
    [InlineData("Сеть", null, "Сеть")]
    public void Preview_translation_and_russian_fallback(string text, string? language, string expected) =>
        Assert.Equal(expected, NetworkChecker.App.Localization.Localizer.Translate(text, language));

    [AvaloniaFact]
    public void Preview_language_does_not_change_system_culture()
    {
        var before = System.Globalization.CultureInfo.CurrentUICulture;
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            Assert.Equal("Network", NetworkChecker.App.Localization.Localizer.T("Сеть"));
            Assert.Equal(before, System.Globalization.CultureInfo.CurrentUICulture);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [Fact]
    public void Unknown_asn_and_timeout_are_readable()
    {
        var hop = new NetworkChecker.App.ViewModels.TraceHopViewModel(
            new NetworkChecker.Core.Net.TraceHop(1, null, [], null, null));
        Assert.Equal("нет ответа", hop.HostText);
        Assert.Equal("ASN неизвестен", hop.AsnLabel);
        Assert.Equal("—", hop.Asn);
        Assert.False(hop.HasPrevious);
    }
}

public class CaptureViewModelTests
{
    [AvaloniaFact]
    public async Task Invalid_capture_clears_old_data_and_reports_error()
    {
        var vm = new CaptureViewModel();
        vm.Packets.Add(new global::NetworkChecker.Core.Capture.CapturePacket("old", "a", "b", 1, 1, "FF"));
        await vm.LoadAsync(new MemoryStream([1, 2, 3]));
        Assert.Empty(vm.Packets);
        Assert.Contains("Не удалось", vm.Status);
        Assert.False(vm.IsBusy);
    }
}

public class LocalizationCoverageTests
{
    [AvaloniaFact]
    public void English_help_and_capture_page_use_english_without_changing_system_culture()
    {
        var currentCulture = System.Globalization.CultureInfo.CurrentUICulture;
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var guide = new GuideViewModel();
            Assert.Equal("Understanding the verdict", guide.Sections[0].Title);
            Assert.All(guide.Sections.SelectMany(s => s.Items), item =>
                Assert.DoesNotMatch("[А-Яа-яЁё]", item.Body));
            var capture = new CaptureViewModel();
            Assert.Equal("Packet viewer", capture.Title);
            Assert.Contains("not included", capture.Status);
            Assert.Equal("Open PCAP / PCAPNG", NetworkChecker.App.Localization.Localizer.T("Открыть PCAP / PCAPNG"));
            Assert.Equal(currentCulture, System.Globalization.CultureInfo.CurrentUICulture);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [AvaloniaFact]
    public void History_row_and_comparison_localize_without_rewriting_saved_record()
    {
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var record = new NetworkChecker.Data.Entities.RunRecord { Headline = "Неизвестный сохранённый текст", DurationMs = 1500, ChecksJson = "[]" };
            var row = new HistoryRowViewModel(record);
            var change = new NetworkChecker.Core.Comparison.CheckChange
            {
                Title = "Сеть",
                Before = NetworkChecker.Core.Models.CheckStatus.Skipped,
                After = NetworkChecker.Core.Models.CheckStatus.Failed,
                Appeared = [],
                Disappeared = [],
                Direction = NetworkChecker.Core.Comparison.ChangeDirection.Unknown
            };
            var comparison = new ComparisonRowViewModel(change);
            Assert.Equal("1.5 s", row.DurationText);
            Assert.Equal("—", row.ScoreText);
            Assert.Equal("Неизвестный сохранённый текст", row.Headline);
            Assert.Equal("Неизвестный сохранённый текст", record.Headline);
            Assert.Equal("Network", comparison.Title);
            Assert.Equal("not comparable", comparison.DirectionText);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [Theory]
    [InlineData("DNS не разрешает example.com", "DNS could not resolve example.com")]
    [InlineData("Активен туннельный интерфейс «Моя сеть»", "Active tunnel interface: Моя сеть")]
    [InlineData("1 из 4", "1 of 4")]
    [InlineData("12 мс", "12 ms")]
    [InlineData("Неизвестное сообщение ОС", "Неизвестное сообщение ОС")]
    public void English_templates_preserve_dynamic_values_and_unknown_text(string input, string expected)
    {
        Assert.Equal(expected, NetworkChecker.App.Localization.Localizer.Translate(input, "en-US"));
        Assert.Equal(input, NetworkChecker.App.Localization.Localizer.Translate(input, "ru-RU"));
    }

    [AvaloniaFact]
    public void Plain_explanation_preserves_failed_check_count_in_english()
    {
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var checks = new[] { new NetworkChecker.Core.Models.CheckResult
            {
                Category = NetworkChecker.Core.Models.CheckCategory.GeoIp,
                Title = "GeoIP", Status = NetworkChecker.Core.Models.CheckStatus.Failed
            } };
            var explanation = NetworkChecker.Core.Plain.PlainLanguage.ForVerdict(Sample.CleanRun().Verdict, checks);
            var translated = NetworkChecker.App.Localization.Localizer.T(explanation.WhatItMeans);
            Assert.Contains("1 checks were skipped or failed", translated);
            Assert.DoesNotMatch("[А-Яа-яЁё]", translated);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [AvaloniaFact]
    public void English_site_model_translates_product_signals_without_changing_site_data()
    {
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var geo = new NetworkChecker.Core.SiteView.SiteGeo("203.0.113.8", "NL", null, null, "Example ISP", "AS123", "UTC", true, true, null);
            var local = new NetworkChecker.Core.SiteView.SiteLocalProfile("Europe/Moscow", TimeSpan.FromHours(3), "ru-RU", "Windows", "NetworkChecker");
            var report = NetworkChecker.Core.SiteView.SiteViewAnalyzer.Build(geo, local, DateTimeOffset.UtcNow, resolveTimeZone: _ => TimeZoneInfo.Utc);
            foreach (var signal in report.Signals)
            {
                var view = new SiteSignalViewModel(signal);
                Assert.DoesNotMatch("[А-Яа-яЁё]", view.Title);
                Assert.DoesNotMatch("[А-Яа-яЁё]", view.Detail);
            }
            foreach (var row in report.Rows)
            {
                var view = new SiteRowViewModel(row);
                Assert.DoesNotMatch("[А-Яа-яЁё]", view.Label);
                Assert.DoesNotMatch("[А-Яа-яЁё]", view.Hint);
            }
            Assert.Equal("203.0.113.8", report.Ip);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [AvaloniaFact]
    public void Network_diagnostic_rows_translate_units_statuses_and_tls_without_touching_data()
    {
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var latency = new LatencyRowViewModel(new NetworkChecker.Core.NetInfo.HostLatency("example.com", "203.0.113.1", 12, 2, 0, 64));
            var mtu = new MtuRowViewModel(new NetworkChecker.Core.NetInfo.MtuProbe("example.com", 1500));
            var tls = new TlsRowViewModel(new NetworkChecker.Core.NetInfo.TlsProbe("example.com", "CN=Example", null, null, "TLS 1.3", true, 12, null, false));
            Assert.Equal("12 ms", latency.MedianText);
            Assert.Equal("ok", latency.StatusText);
            Assert.Equal("1500 bytes", mtu.ResultText);
            Assert.Equal("Certificate validation failed or status unknown", tls.ValidationText);
            Assert.Equal("203.0.113.1", latency.Address);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }

    [Fact]
    public void Every_russian_static_resource_has_an_english_translation()
    {
        var missing = NetworkChecker.App.Localization.Localizer.Resources
            .Where(pair => System.Text.RegularExpressions.Regex.IsMatch(pair.Value, "[А-Яа-яЁё]") &&
                NetworkChecker.App.Localization.Localizer.Translate(pair.Value, "en-US") == pair.Value)
            .Select(pair => pair.Key).ToArray();
        Assert.True(missing.Length == 0, "Missing English resource translations: " + string.Join(", ", missing));
    }

    [AvaloniaFact]
    public void English_verdict_preserves_uncertainty_and_failure_count()
    {
        try
        {
            NetworkChecker.App.Localization.Localizer.Configure("en-US");
            var summary = "В доступных данных не найдены значимые признаки. Это не исключает VPN или прокси." +
                " Индекс условный, не вероятность; влияние на браузер отдельно не проверялось." +
                " Часть модулей не отработала (3) — вердикт неполный.";
            var result = NetworkChecker.App.Localization.Localizer.VerdictSummary(summary);
            Assert.Contains("does not rule out", result);
            Assert.Contains("not a probability", result);
            Assert.Contains("failed (3)", result);
            Assert.DoesNotMatch("[А-Яа-яЁё]", result);
        }
        finally { NetworkChecker.App.Localization.Localizer.Configure("ru-RU"); }
    }
}
