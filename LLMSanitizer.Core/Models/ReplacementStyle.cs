namespace LLMSanitizer.Core.Models;

/// <summary>
/// Стиль замены конфиденциальных данных в выходном тексте.
/// </summary>
public enum ReplacementStyle
{
    /// <summary>
    /// Наглядные плейсхолдеры в угловых скобках: &lt;IP_LOCAL_1&gt;, &lt;TOKEN_1&gt; и т.д.
    /// </summary>
    Placeholders = 0,

    /// <summary>
    /// Валидный синтаксис (RFC-фейки): 10.255.0.1, 192.0.2.1, host1.example.invalid, REDACTED_TOKEN_1 и т.д.
    /// </summary>
    ValidSyntax = 1
}