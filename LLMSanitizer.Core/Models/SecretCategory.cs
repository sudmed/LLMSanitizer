using LLMSanitizer.Core.Localization;

namespace LLMSanitizer.Core.Models;

/// <summary>
/// Категория обнаруженного конфиденциального фрагмента.
/// </summary>
public enum SecretCategory
{
    IpLocal,
    IpPublic,
    IpV6,
    Mac,
    Token,
    SecretUrl,
    Password,
    Domain,
    Host,
    User,
    Email,
    Phone,
    BankCard,
    Inn,
    Snils,
    Hash,
    Custom
}

/// <summary>
/// Цветовая/логическая группа категории для UI-подсветки и бейджей.
/// </summary>
public enum SecretUiGroup
{
    Network,
    TokenOrUrl,
    Password,
    DomainOrOther
}

public static class SecretCategoryExtensions
{
    /// <summary>
    /// Возвращает стандартный префикс плейсхолдера для категории.
    /// </summary>
    public static string GetDefaultPrefix(this SecretCategory category) => category switch
    {
        SecretCategory.IpLocal => "IP_LOCAL",
        SecretCategory.IpPublic => "IP_PUBLIC",
        SecretCategory.IpV6 => "IPV6",
        SecretCategory.Mac => "MAC",
        SecretCategory.Token => "TOKEN",
        SecretCategory.SecretUrl => "SECRET_URL",
        SecretCategory.Password => "PASSWORD",
        SecretCategory.Domain => "DOMAIN",
        SecretCategory.Host => "HOST",
        SecretCategory.User => "USER",
        SecretCategory.Email => "EMAIL",
        SecretCategory.Phone => "PHONE",
        SecretCategory.BankCard => "CARD",
        SecretCategory.Inn => "INN",
        SecretCategory.Snils => "SNILS",
        SecretCategory.Hash => "HASH",
        SecretCategory.Custom => "CUSTOM",
        _ => "SECRET"
    };

    /// <summary>
    /// Возвращает локализованное название категории для таблицы «Карта замен».
    /// </summary>
    public static string GetDisplayName(this SecretCategory category, string? language = null)
    {
        if (CoreLocalization.IsEnglish(language))
        {
            return category switch
            {
                SecretCategory.IpLocal => "Local IP",
                SecretCategory.IpPublic => "Public IP",
                SecretCategory.IpV6 => "IPv6",
                SecretCategory.Mac => "MAC Address",
                SecretCategory.Token => "Token / Key",
                SecretCategory.SecretUrl => "Secret URL",
                SecretCategory.Password => "Password / Creds",
                SecretCategory.Domain => "Domain",
                SecretCategory.Host => "Hostname",
                SecretCategory.User => "Username",
                SecretCategory.Email => "Email",
                SecretCategory.Phone => "Phone",
                SecretCategory.BankCard => "Bank Card",
                SecretCategory.Inn => "Tax ID (INN)",
                SecretCategory.Snils => "SNILS",
                SecretCategory.Hash => "Hash / High Entropy",
                SecretCategory.Custom => "Custom Rule",
                _ => "Secret"
            };
        }

        return category switch
        {
            SecretCategory.IpLocal => "IP (лок.)",
            SecretCategory.IpPublic => "IP (публ.)",
            SecretCategory.IpV6 => "IPv6",
            SecretCategory.Mac => "MAC",
            SecretCategory.Token => "Токен/Ключ",
            SecretCategory.SecretUrl => "Секретный URL",
            SecretCategory.Password => "Пароль/Креды",
            SecretCategory.Domain => "Домен",
            SecretCategory.Host => "Хост",
            SecretCategory.User => "Пользователь",
            SecretCategory.Email => "Email",
            SecretCategory.Phone => "Телефон",
            SecretCategory.BankCard => "Банк. карта",
            SecretCategory.Inn => "ИНН",
            SecretCategory.Snils => "СНИЛС",
            SecretCategory.Hash => "Энтропия/Хэш",
            SecretCategory.Custom => "Своё правило",
            _ => "Секрет"
        };
    }

    /// <summary>
    /// Возвращает группу подсветки для правой панели редактора.
    /// </summary>
    public static SecretUiGroup GetUiGroup(this SecretCategory category) => category switch
    {
        SecretCategory.IpLocal or SecretCategory.IpPublic or SecretCategory.IpV6 or SecretCategory.Mac
            => SecretUiGroup.Network,
        SecretCategory.Token or SecretCategory.SecretUrl or SecretCategory.Hash
            => SecretUiGroup.TokenOrUrl,
        SecretCategory.Password
            => SecretUiGroup.Password,
        _ => SecretUiGroup.DomainOrOther
    };

    /// <summary>
    /// Определяет, должно ли сопоставление значений в данной категории игнорировать регистр символов.
    /// </summary>
    public static bool IsCaseInsensitive(this SecretCategory category) =>
        category is SecretCategory.Domain or SecretCategory.Host or SecretCategory.IpV6 or SecretCategory.Mac;

    /// <summary>
    /// Возвращает нормализованный ключ для детерминированного сопоставления в SessionVault.
    /// </summary>
    public static string NormalizeForVault(this SecretCategory category, string originalValue) =>
        category.IsCaseInsensitive() ? originalValue.ToLowerInvariant() : originalValue;
}