using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Сериализуемая конфигурация приложения (config.json).
/// Никогда не содержит исходных текстов или сессионных секретов (Zero-Leak).
/// </summary>
public sealed class AppConfig
{
    // Внешний вид и окно
    public bool IsDarkTheme { get; set; } = true;
    public double EditorFontSize { get; set; } = 10.0;
    public double WindowWidth { get; set; } = 1240.0;
    public double WindowHeight { get; set; } = 780.0;
    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public bool IsMaximized { get; set; } = false;
    public bool Topmost { get; set; } = false;
    public bool IsVaultExpanded { get; set; } = true;
    public double VaultPanelHeight { get; set; } = 150.0;

    // Поведение и трей
    public bool MinimizeToTrayOnCopy { get; set; } = false;
    public bool StartMinimizedToTray { get; set; } = false;
    public bool AutoStartWithWindows { get; set; } = false;

    // Глобальный хоткей (по умолчанию Ctrl+Alt+S)
    public bool HotkeyCtrl { get; set; } = true;
    public bool HotkeyAlt { get; set; } = true;
    public bool HotkeyShift { get; set; } = false;
    public bool HotkeyWin { get; set; } = false;
    public string HotkeyKey { get; set; } = "S";

    // Параметры конвейера санитизации
    public ReplacementStyle ReplacementStyle { get; set; } = ReplacementStyle.Placeholders;
    public bool EnableNetwork { get; set; } = true;
    public bool EnableTokens { get; set; } = true;
    public bool EnablePasswords { get; set; } = true;
    public bool EnableDomains { get; set; } = true;
    public bool EnablePii { get; set; } = true;
    public bool EnableEntropy { get; set; } = false;
    public bool EnableCustomRules { get; set; } = true;

    // Продвинутые опции
    public bool MaskAllExternalDomains { get; set; } = false;
    public bool EnablePiiEmails { get; set; } = true;
    public bool EnablePiiPhones { get; set; } = true;
    public bool EnablePiiBankCards { get; set; } = true;
    public bool EnablePiiRuDocuments { get; set; } = false;
    public double HexEntropyThreshold { get; set; } = 3.3;
    public double Base64EntropyThreshold { get; set; } = 4.2;

    // Пользовательские списки
    public List<string> AllowlistItems { get; set; } = Allowlist.GetDefaultItems();
    public List<string> SensitiveKeys { get; set; } = [.. SanitizeOptions.DefaultSensitiveKeys];
    public List<string> CustomDomains { get; set; } = [];
    public List<CustomRule> CustomRules { get; set; } = [];
}

/// <summary>
/// Оперативное состояние текущей сессии, хранящееся только в RAM.
/// </summary>
public sealed class SessionFilterState
{
    public List<string> ManualSecrets { get; } = [];
    public HashSet<string> SessionExcludedValues { get; } = new(StringComparer.Ordinal);
    public HashSet<string> DisabledVaultKeys { get; } = new(StringComparer.Ordinal);

    public void Clear()
    {
        ManualSecrets.Clear();
        SessionExcludedValues.Clear();
        DisabledVaultKeys.Clear();
    }

    public SanitizeOptions BuildOptions(AppConfig cfg) => new()
    {
        ReplacementStyle = cfg.ReplacementStyle,
        EnableNetwork = cfg.EnableNetwork,
        EnableTokens = cfg.EnableTokens,
        EnablePasswords = cfg.EnablePasswords,
        EnableDomains = cfg.EnableDomains,
        EnablePii = cfg.EnablePii,
        EnableEntropy = cfg.EnableEntropy,
        EnableCustomRules = cfg.EnableCustomRules,
        MaskAllExternalDomains = cfg.MaskAllExternalDomains,
        EnablePiiEmails = cfg.EnablePiiEmails,
        EnablePiiPhones = cfg.EnablePiiPhones,
        EnablePiiBankCards = cfg.EnablePiiBankCards,
        EnablePiiRuDocuments = cfg.EnablePiiRuDocuments,
        HexEntropyThreshold = cfg.HexEntropyThreshold,
        Base64EntropyThreshold = cfg.Base64EntropyThreshold,
        AllowlistItems = [.. cfg.AllowlistItems],
        SensitiveKeys = [.. cfg.SensitiveKeys],
        InternalDomainZones = [.. SanitizeOptions.DefaultInternalDomainZones],
        CustomDomains = [.. cfg.CustomDomains],
        CustomRules = cfg.CustomRules.Select(static r => r.Clone()).ToList(),
        ManualSecrets = [.. ManualSecrets],
        SessionExcludedValues = new HashSet<string>(SessionExcludedValues, StringComparer.Ordinal),
        DisabledVaultKeys = new HashSet<string>(DisabledVaultKeys, StringComparer.Ordinal)
    };
}