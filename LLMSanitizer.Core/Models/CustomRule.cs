using System.Text.RegularExpressions;
using LLMSanitizer.Core.Localization;

namespace LLMSanitizer.Core.Models;

/// <summary>
/// Пользовательское правило поиска на основе регулярного выражения.
/// </summary>
public sealed class CustomRule
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private string _pattern = string.Empty;
    private Regex? _compiledRegex;
    private bool _isPatternInvalid;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Новое правило";

    public string Pattern
    {
        get => _pattern;
        set
        {
            if (_pattern != value)
            {
                _pattern = value ?? string.Empty;
                _compiledRegex = null;
                _isPatternInvalid = false;
            }
        }
    }

    public string PlaceholderPrefix { get; set; } = "CUSTOM";
    public bool IsEnabled { get; set; } = true;

    public Regex? GetCompiledRegex()
    {
        if (_isPatternInvalid || string.IsNullOrWhiteSpace(_pattern))
            return null;

        if (_compiledRegex is not null)
            return _compiledRegex;

        try
        {
            _compiledRegex = new Regex(
                _pattern,
                RegexOptions.Compiled | RegexOptions.CultureInvariant,
                RegexTimeout);
            return _compiledRegex;
        }
        catch (ArgumentException)
        {
            _isPatternInvalid = true;
            return null;
        }
    }

    public static bool TryValidatePattern(string? pattern, out string? errorMessage, string? language = null)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            errorMessage = CoreLocalization.IsEnglish(language)
                ? "Regular expression cannot be empty."
                : "Регулярное выражение не может быть пустым.";
            return false;
        }

        try
        {
            _ = new Regex(pattern, RegexOptions.CultureInvariant, RegexTimeout);
            errorMessage = null;
            return true;
        }
        catch (ArgumentException ex)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    public CustomRule Clone() => new()
    {
        Id = Id,
        Name = Name,
        Pattern = Pattern,
        PlaceholderPrefix = PlaceholderPrefix,
        IsEnabled = IsEnabled
    };
}