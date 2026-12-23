namespace NetworkChecker.Core;

/// <summary>Версия приложения. Источник один — Version в Directory.Build.props.</summary>
public static class AppInfo
{
    public static string Version { get; } = typeof(AppInfo).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
}
