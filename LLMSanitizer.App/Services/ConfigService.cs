using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Microsoft.Win32;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Портативное сохранение и загрузка настроек (config.json рядом с .exe,
/// при отсутствии прав записи — fallback в %AppData%\LLMSanitizer\config.json).
/// </summary>
public sealed class ConfigService
{
    private const string ConfigFileName = "config.json";
    private const string RunRegistryKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AutoStartValueName = "LLMSanitizer";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _portablePath;
    private readonly string _appDataPath;

    public string ActiveConfigPath { get; private set; }

    public ConfigService()
    {
        _portablePath = Path.Combine(AppContext.BaseDirectory, ConfigFileName);
        string appDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "LLMSanitizer");
        _appDataPath = Path.Combine(appDataDir, ConfigFileName);
        ActiveConfigPath = _portablePath;
    }

    public AppConfig Load()
    {
        string? pathToRead = null;
        if (File.Exists(_portablePath))
            pathToRead = _portablePath;
        else if (File.Exists(_appDataPath))
            pathToRead = _appDataPath;

        if (pathToRead is not null)
        {
            try
            {
                string json = File.ReadAllText(pathToRead);
                AppConfig? loaded = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (loaded is not null)
                {
                    ActiveConfigPath = pathToRead;
                    NormalizeLoadedConfig(loaded);
                    loaded.AutoStartWithWindows = IsWindowsAutoStartEnabled();
                    return loaded;
                }
            }
            catch
            {
                // Повреждённый JSON — безопасный откат к настройкам по умолчанию
            }
        }

        return new AppConfig
        {
            AutoStartWithWindows = IsWindowsAutoStartEnabled()
        };
    }

    public void Save(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        string json = JsonSerializer.Serialize(config, JsonOptions);

        if (TryWriteFile(_portablePath, json))
        {
            ActiveConfigPath = _portablePath;
            return;
        }

        if (TryWriteFile(_appDataPath, json))
        {
            ActiveConfigPath = _appDataPath;
        }
    }

    public static bool IsWindowsAutoStartEnabled()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunRegistryKeyPath, writable: false);
            return key?.GetValue(AutoStartValueName) is string val && !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static bool SetWindowsAutoStart(bool enable)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunRegistryKeyPath, writable: true);
            if (key is null)
                return false;

            if (enable)
            {
                string? exePath = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exePath))
                    return false;

                key.SetValue(AutoStartValueName, $"\"{exePath}\"");
            }
            else
            {
                if (key.GetValue(AutoStartValueName) is not null)
                    key.DeleteValue(AutoStartValueName, throwOnMissingValue: false);
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryWriteFile(string targetPath, string content)
    {
        try
        {
            string? dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            string tempPath = targetPath + ".tmp";
            File.WriteAllText(tempPath, content);
            File.Move(tempPath, targetPath, overwrite: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void NormalizeLoadedConfig(AppConfig cfg)
    {
        if (!string.IsNullOrWhiteSpace(cfg.Language))
        {
            string normalizedLang = cfg.Language.Trim().ToLowerInvariant();
            cfg.Language = normalizedLang is "ru" or "en" ? normalizedLang : null;
        }
        else
        {
            cfg.Language = null;
        }

        cfg.EditorFontSize = Math.Clamp(cfg.EditorFontSize, 8.0, 26.0);
        cfg.WindowWidth = Math.Max(780.0, cfg.WindowWidth);
        cfg.WindowHeight = Math.Max(520.0, cfg.WindowHeight);
        cfg.VaultPanelHeight = Math.Clamp(cfg.VaultPanelHeight, 80.0, 450.0);
        cfg.HexEntropyThreshold = Math.Clamp(cfg.HexEntropyThreshold, 1.5, 4.0);
        cfg.Base64EntropyThreshold = Math.Clamp(cfg.Base64EntropyThreshold, 2.5, 6.0);

        cfg.AllowlistItems ??= Allowlist.GetDefaultItems();
        cfg.Blacklist ??= new();
        if (cfg.SensitiveKeys is null || cfg.SensitiveKeys.Count == 0)
            cfg.SensitiveKeys = [.. SanitizeOptions.DefaultSensitiveKeys];
        cfg.CustomDomains ??= [];
        cfg.CustomRules ??= [];
    }
}