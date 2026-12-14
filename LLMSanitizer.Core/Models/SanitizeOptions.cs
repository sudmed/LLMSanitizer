using LLMSanitizer.Core.Engine;

namespace LLMSanitizer.Core.Models;

/// <summary>
/// Настройки конвейера санитизации.
/// </summary>
public sealed class SanitizeOptions
{
    public static readonly IReadOnlyList<string> DefaultSensitiveKeys =
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "auth_key",
        "subscription_url",
        "sub_url",
        "webhook",
        "dsn",
        "connection_string",
        "cookie",
        "session_id",
        "bot_token"
    ];

    public static readonly IReadOnlyList<string> DefaultInternalDomainZones =
    [
        "local",
        "lan",
        "internal",
        "corp",
        "home",
        "localdomain",
        "arpa",
        "intranet"
    ];

    public ReplacementStyle ReplacementStyle { get; set; } = ReplacementStyle.Placeholders;

    // Основные категории (Ряд 2 главной панели)
    public bool EnableNetwork { get; set; } = true;
    public bool EnableTokens { get; set; } = true;
    public bool EnablePasswords { get; set; } = true;
    public bool EnableDomains { get; set; } = true;
    public bool EnablePii { get; set; } = true;
    public bool EnableEntropy { get; set; } = false;
    public bool EnableCustomRules { get; set; } = true;

    // Опциональные подфлаги Доменов и PII
    public bool MaskAllExternalDomains { get; set; } = false;
    public bool EnablePiiEmails { get; set; } = true;
    public bool EnablePiiPhones { get; set; } = true;
    public bool EnablePiiBankCards { get; set; } = true;
    public bool EnablePiiRuDocuments { get; set; } = false;

    // Пороги энтропии Шеннона (Слой 3)
    public double HexEntropyThreshold { get; set; } = 3.3;
    public double Base64EntropyThreshold { get; set; } = 4.2;

    // Списки конфигурации
    public List<string> AllowlistItems { get; set; } = Allowlist.GetDefaultItems();
    public List<string> SensitiveKeys { get; set; } = [.. DefaultSensitiveKeys];
    public List<string> InternalDomainZones { get; set; } = [.. DefaultInternalDomainZones];
    public List<string> CustomDomains { get; set; } = [];
    public List<CustomRule> CustomRules { get; set; } = [];

    /// <summary>
    /// Ручные маскировки текущей сессии («Замаскировать везде (Ctrl+M)»).
    /// </summary>
    public List<string> ManualSecrets { get; set; } = [];

    /// <summary>
    /// Значения, полностью исключённые из поиска в текущей сессии («Исключить (не скрывать)»).
    /// </summary>
    public HashSet<string> SessionExcludedValues { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// VaultKey записей в «Карте замен», у которых пользователь снял чекбокс [ ].
    /// Записи остаются в таблице карты замен, но не заменяются в очищенном тексте.
    /// </summary>
    public HashSet<string> DisabledVaultKeys { get; set; } = new(StringComparer.Ordinal);

    public SanitizeOptions Clone() => new()
    {
        ReplacementStyle = ReplacementStyle,
        EnableNetwork = EnableNetwork,
        EnableTokens = EnableTokens,
        EnablePasswords = EnablePasswords,
        EnableDomains = EnableDomains,
        EnablePii = EnablePii,
        EnableEntropy = EnableEntropy,
        EnableCustomRules = EnableCustomRules,
        MaskAllExternalDomains = MaskAllExternalDomains,
        EnablePiiEmails = EnablePiiEmails,
        EnablePiiPhones = EnablePiiPhones,
        EnablePiiBankCards = EnablePiiBankCards,
        EnablePiiRuDocuments = EnablePiiRuDocuments,
        HexEntropyThreshold = HexEntropyThreshold,
        Base64EntropyThreshold = Base64EntropyThreshold,
        AllowlistItems = [.. AllowlistItems],
        SensitiveKeys = [.. SensitiveKeys],
        InternalDomainZones = [.. InternalDomainZones],
        CustomDomains = [.. CustomDomains],
        CustomRules = CustomRules.Select(r => r.Clone()).ToList(),
        ManualSecrets = [.. ManualSecrets],
        SessionExcludedValues = new HashSet<string>(SessionExcludedValues, StringComparer.Ordinal),
        DisabledVaultKeys = new HashSet<string>(DisabledVaultKeys, StringComparer.Ordinal)
    };
}