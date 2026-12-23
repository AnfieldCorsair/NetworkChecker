using System.Diagnostics;
using System.Globalization;
using System.Net;
using NetworkChecker.Core.Abstractions;
using NetworkChecker.Core.Models;
using NetworkChecker.Core.Net;

namespace NetworkChecker.Core.Checks;

/// <summary>
/// GeoIP + hosting/proxy-сигналы. Идея — из Android-приложения RKNHardering, реализация своя:
/// несколько независимых провайдеров, majority vote по hosting, «хоть один» по proxy.
/// </summary>
public sealed class GeoIpCheck(IHttpProbe http) : ICheck
{
    private readonly IHttpProbe _http = http;

    public CheckCategory Category => CheckCategory.GeoIp;
    public string Title => "GeoIP и репутация IP";
    public string Subtitle => "Страна, hosting, proxy/VPN/Tor по мнению внешних сервисов";
    public int Weight => 20;

    public async Task<CheckResult> RunAsync(CheckContext context, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var findings = new List<Finding>();
        var metrics = new List<Metric>();
        var timeout = TimeSpan.FromSeconds(context.Options.RequestTimeoutSeconds);

        if (context.Options.OfflineMode)
        {
            return new CheckResult
            {
                Category = Category,
                Title = Title,
                Subtitle = Subtitle,
                Status = CheckStatus.Skipped,
                Weight = Weight,
                Findings = [Finding.Info("Офлайн-режим", "Запросы к GeoIP-провайдерам отключены в настройках.")],
                Duration = sw.Elapsed,
            };
        }

        var results = new List<(string Provider, GeoIpParser.GeoInfo Info, TimeSpan Elapsed)>();
        foreach (var provider in context.Options.GeoIpProviders)
        {
            ct.ThrowIfCancellationRequested();
            context.Progress($"GeoIP: {new Uri(provider).Host}");
            var response = await _http.GetAsync(new Uri(provider), timeout, ignoreProxy: false, ct).ConfigureAwait(false);
            if (!response.Success || string.IsNullOrWhiteSpace(response.Body)) continue;
            var info = GeoIpParser.Parse(response.Body);
            if (info is null || !IPAddress.TryParse(info.Ip, out _)) continue;
            results.Add((new Uri(provider).Host, info, response.Elapsed));
            context.CollectIp($"GeoIP · {new Uri(provider).Host}", info.Ip!, info.IsRussian,
                info.Country is null ? null : GeoCountries.Name(info.Country), IpChannel.Web);
        }

        if (results.Count == 0)
        {
            return CheckResult.Failed(Category, Title, "Ни один GeoIP-провайдер не ответил данными", sw.Elapsed, Weight);
        }

        var (Provider, Info, Elapsed) = results[0];
        var primaryIp = IPAddress.Parse(Info.Ip!);
        if (primaryIp.IsIPv4MappedToIPv6) primaryIp = primaryIp.MapToIPv4();
        var comparable = results.Where(r =>
        {
            var candidate = IPAddress.Parse(r.Info.Ip!);
            if (candidate.IsIPv4MappedToIPv6) candidate = candidate.MapToIPv4();
            return candidate.Equals(primaryIp);
        }).ToList();
        var country = Info.Country ?? comparable.FirstOrDefault(r => r.Info.Country is not null).Info?.Country;
        var hostingVotes = comparable.Count(r => r.Info.Hosting == true);
        var hostingTotal = comparable.Count(r => r.Info.Hosting is not null);
        var proxyHit = comparable.FirstOrDefault(r => r.Info.Proxy == true);
        var isHosting = hostingTotal > 0 && hostingVotes * 2 > hostingTotal;
        var isProxy = proxyHit.Info is not null;
        var foreign = country is not null && !country.Equals("RU", StringComparison.OrdinalIgnoreCase);

        metrics.Add(new Metric("Внешний IP", Masking.Ip(Info.Ip), "как видят внешние сервисы"));
        metrics.Add(new Metric("Страна", $"{GeoCountries.Name(country)} ({country ?? "—"})", Provider));
        if (Info.Asn is not null) metrics.Add(new Metric("ASN", Info.Asn, Info.Org));
        if (Info.Isp is not null) metrics.Add(new Metric("Провайдер", Info.Isp, Info.City));
        metrics.Add(new Metric("Hosting", hostingTotal == 0 ? "нет данных" : $"{hostingVotes}/{hostingTotal} голосов"));
        metrics.Add(new Metric("Провайдеров ответило", results.Count.ToString(CultureInfo.InvariantCulture), string.Join(", ", results.Select(r => r.Provider))));

        if (isHosting)
        {
            findings.Add(Finding.Warning(
                "IP принадлежит хостингу/дата-центру",
                "Большинство совместимых источников считают адрес hosting. Для домашнего подключения это нетипично.",
                $"{hostingVotes} из {hostingTotal} источников: hosting=true"));
        }

        if (isProxy)
        {
            findings.Add(Finding.Critical(
                "IP помечен как proxy/VPN/Tor",
                "Один из провайдеров присвоил такую метку; она может быть неточной или устаревшей.",
                $"{proxyHit.Provider}: proxy=true"));
        }

        if (foreign)
        {
            findings.Add(isHosting || isProxy
                ? Finding.Notice("Внешний IP не российский", $"Страна выхода: {GeoCountries.Name(country)}.")
                : Finding.Notice("Внешний IP не российский, но без hosting/proxy",
                    "Методика относит такой случай к needsReview: иностранный адрес без явных признаков дата-центра."));
        }

        var reputationKnown = comparable.Any(r => r.Info.Proxy is not null || r.Info.Hosting is not null);
        if (!foreign && !isHosting && !isProxy && country is not null && reputationKnown)
            findings.Add(Finding.Info("Признаков не найдено", "В доступных данных нет положительных hosting/proxy-меток; источники могут ошибаться."));
        if (country is null || !reputationKnown)
            findings.Add(Finding.Notice("Данные GeoIP неполные", "Страна или сведения о репутации отсутствуют; отсутствие метки не означает, что адрес чистый."));
        if (comparable.Count != results.Count)
            findings.Add(Finding.Notice("Провайдеры сообщили разные IP", "Метки репутации объединены только для выбранного адреса; другие адреса не включены в голосование."));

        var distinctCountries = comparable.Select(r => r.Info.Country).Where(c => c is not null).Distinct().Count();
        if (distinctCountries > 1)
        {
            findings.Add(Finding.Notice(
                "Провайдеры расходятся в стране",
                "GeoIP-базы сообщили разные страны для одного адреса; расположение по IP может быть неточным.",
                string.Join(", ", results.Select(r => $"{r.Provider}={r.Info.Country}"))));
        }

        // Методика: hosting/proxy — detected; иностранный адрес без них — needsReview.
        var status = isProxy || isHosting ? CheckStatus.Detected
            : foreign || country is null || !reputationKnown || comparable.Count != results.Count || distinctCountries > 1 ? CheckStatus.NeedsReview
            : CheckStatus.Clean;

        return new CheckResult
        {
            Category = Category,
            Title = Title,
            Subtitle = Subtitle,
            Status = status,
            Findings = findings,
            Metrics = metrics,
            Duration = sw.Elapsed,
            Weight = Weight,
        };
    }
}
