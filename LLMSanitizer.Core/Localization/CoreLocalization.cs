namespace LLMSanitizer.Core.Localization;

/// <summary>
/// Потокобезопасное хранилище активного языка для отображаемых строк ядра LLMSanitizer.Core.
/// </summary>
public static class CoreLocalization
{
    public const string Russian = "ru";
    public const string English = "en";

    private static volatile string _currentLanguage = Russian;

    /// <summary>
    /// Текущий язык интерфейса ядра ("ru" или "en").
    /// </summary>
    public static string CurrentLanguage
    {
        get => _currentLanguage;
        set => _currentLanguage = Normalize(value);
    }

    /// <summary>
    /// Нормализует код языка строго к "ru" или "en".
    /// </summary>
    public static string Normalize(string? language)
    {
        if (!string.IsNullOrWhiteSpace(language) &&
            language.Trim().Equals(English, StringComparison.OrdinalIgnoreCase))
        {
            return English;
        }

        return Russian;
    }

    /// <summary>
    /// Возвращает true, если указанный (или текущий) язык — английский.
    /// </summary>
    public static bool IsEnglish(string? language = null) =>
        string.Equals(
            language is null ? _currentLanguage : Normalize(language),
            English,
            StringComparison.Ordinal);
}
