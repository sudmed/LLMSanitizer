using System.Globalization;
using System.Windows;
using LLMSanitizer.Core.Localization;

namespace LLMSanitizer.App.Localization;

/// <summary>
/// Сервис динамической локализации WPF-приложения через встроенные ResourceDictionary
/// (без satellite-сборок — 100% single-file .exe).
/// </summary>
public static class LocalizationService
{
    private const string LocalizationUriPrefix = "Localization/Strings.";

    public static string CurrentLanguage { get; private set; } = CoreLocalization.Russian;

    public static event Action? LanguageChanged;

    /// <summary>
    /// Подменяет словарь локализации (Strings.ru.xaml ↔ Strings.en.xaml) на лету,
    /// не затрагивая активный словарь темы, синхронизирует CoreLocalization и уведомляет подписчиков.
    /// </summary>
    public static void ApplyLanguage(string language)
    {
        string normalized = CoreLocalization.Normalize(language);
        string uri = normalized == CoreLocalization.English
            ? "Localization/Strings.en.xaml"
            : "Localization/Strings.ru.xaml";

        Application? app = Application.Current;
        if (app is not null)
        {
            var newDict = new ResourceDictionary { Source = new Uri(uri, UriKind.Relative) };
            var merged = app.Resources.MergedDictionaries;

            int existingIdx = -1;
            for (int i = 0; i < merged.Count; i++)
            {
                string? source = merged[i].Source?.OriginalString;
                if (source is not null &&
                    source.Contains(LocalizationUriPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    existingIdx = i;
                    break;
                }
            }

            if (existingIdx >= 0)
                merged[existingIdx] = newDict;
            else
                merged.Add(newDict);
        }

        CurrentLanguage = normalized;
        CoreLocalization.CurrentLanguage = normalized;
        LanguageChanged?.Invoke();
    }

    /// <summary>
    /// Возвращает локализованную строку по ключу с безопасным fallback на сам ключ.
    /// </summary>
    public static string Get(string key)
    {
        if (Application.Current?.TryFindResource(key) is string localized)
            return localized;

        return key;
    }

    /// <summary>
    /// Возвращает отформатированную локализованную строку по ключу.
    /// </summary>
    public static string Format(string key, params object[] args) =>
        string.Format(CultureInfo.InvariantCulture, Get(key), args);
}
