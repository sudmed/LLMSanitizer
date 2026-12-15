using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Генератор детерминированных плейсхолдеров и синтаксически валидных RFC-фейков.
/// </summary>
public static class FakeValueGenerator
{
    public static string GeneratePlaceholder(SecretCategory category, int index, string? customPrefix = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(index, 1);
        string prefix = string.IsNullOrWhiteSpace(customPrefix)
            ? category.GetDefaultPrefix()
            : SecretMatch.NormalizePrefix(customPrefix);

        return $"<{prefix}_{index}>";
    }

    public static string GenerateValidSyntax(SecretCategory category, int index, string? customPrefix = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(index, 1);

        return category switch
        {
            SecretCategory.IpLocal => GenerateLocalIpv4(index),
            SecretCategory.IpPublic => GeneratePublicIpv4(index),
            SecretCategory.IpV6 => GenerateIpv6(index),
            SecretCategory.Mac => GenerateMac(index),
            SecretCategory.Domain => $"host{index}.example.invalid",
            SecretCategory.Host => $"host{index}",
            SecretCategory.User => $"user{index}",
            SecretCategory.SecretUrl => $"https://sanitized{index}.example.invalid/redacted",
            SecretCategory.Email => $"user{index}@example.invalid",
            SecretCategory.Token => $"REDACTED_TOKEN_{index}",
            SecretCategory.Password => $"REDACTED_PASS_{index}",
            SecretCategory.Hash => $"REDACTED_HASH_{index}",
            SecretCategory.Phone => $"REDACTED_PHONE_{index}",
            SecretCategory.BankCard => $"REDACTED_CARD_{index}",
            SecretCategory.Inn => $"REDACTED_INN_{index}",
            SecretCategory.Snils => $"REDACTED_SNILS_{index}",
            SecretCategory.Custom => GenerateCustomValidSyntax(index, customPrefix),
            _ => $"REDACTED_SECRET_{index}"
        };
    }

    public static string Generate(
        SecretCategory category,
        int index,
        ReplacementStyle style,
        string? customPrefix = null)
    {
        return style == ReplacementStyle.ValidSyntax
            ? GenerateValidSyntax(category, index, customPrefix)
            : GeneratePlaceholder(category, index, customPrefix);
    }

    private static string GenerateLocalIpv4(int index)
    {
        // 10.255.0.1, 10.255.0.2 ... без 0 и 255 в последнем октете
        int zeroBased = index - 1;
        int o4 = (zeroBased % 254) + 1;
        int o3 = (zeroBased / 254) % 256;
        int o2 = 255 - ((zeroBased / (254 * 256)) % 256);
        return $"10.{o2}.{o3}.{o4}";
    }

    private static string GeneratePublicIpv4(int index)
    {
        // RFC 5737: TEST-NET-1 (192.0.2.0/24), TEST-NET-2 (198.51.100.0/24), TEST-NET-3 (203.0.113.0/24)
        if (index <= 254)
            return $"192.0.2.{index}";

        if (index <= 508)
            return $"198.51.100.{index - 254}";

        if (index <= 762)
            return $"203.0.113.{index - 508}";

        // Fallback для огромных логов: RFC 2544 benchmarking block 198.18.0.0/15
        int rem = index - 763;
        int o4 = (rem % 254) + 1;
        int o3 = (rem / 254) % 256;
        int o2 = 18 + ((rem / (254 * 256)) % 2);
        return $"198.{o2}.{o3}.{o4}";
    }

    private static string GenerateIpv6(int index)
    {
        // RFC 3849: 2001:db8::/32
        if (index <= 0xFFFF)
            return $"2001:db8::{index:x}";

        int high = (index >> 16) & 0xFFFF;
        int low = index & 0xFFFF;
        return $"2001:db8::{high:x}:{low:x}";
    }

    private static string GenerateMac(int index)
    {
        // Локально администрируемый unicast MAC: 02:00:00:00:00:01 ...
        long val = index;
        byte b2 = (byte)((val >> 32) & 0xFF);
        byte b3 = (byte)((val >> 24) & 0xFF);
        byte b4 = (byte)((val >> 16) & 0xFF);
        byte b5 = (byte)((val >> 8) & 0xFF);
        byte b6 = (byte)(val & 0xFF);
        return $"02:{b2:x2}:{b3:x2}:{b4:x2}:{b5:x2}:{b6:x2}";
    }

    private static string GenerateCustomValidSyntax(int index, string? customPrefix)
    {
        string prefix = string.IsNullOrWhiteSpace(customPrefix)
            ? "CUSTOM"
            : SecretMatch.NormalizePrefix(customPrefix);

        return $"REDACTED_{prefix}_{index}";
    }
}