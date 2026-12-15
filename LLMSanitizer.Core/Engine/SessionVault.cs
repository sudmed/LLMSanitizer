using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Потокобезопасное сессионное хранилище соответствий (OriginalValue &lt;-&gt; ReplacedValue)
/// и контекстно обнаруженных сущностей текущей сессии (домены resolv.conf, хосты и пользователи).
/// Хранится исключительно в оперативной памяти (RAM) и никогда не сохраняется на диск.
/// </summary>
public sealed class SessionVault
{
    public sealed class StoredSecret
    {
        public required string VaultKey { get; init; }
        public required SecretCategory Category { get; init; }
        public required string Prefix { get; init; }
        public required int Index { get; init; }
        public required string OriginalValue { get; init; }
        public required string PlaceholderValue { get; init; }
        public required string ValidSyntaxValue { get; init; }

        public string GetReplacement(ReplacementStyle style) =>
            style == ReplacementStyle.ValidSyntax ? ValidSyntaxValue : PlaceholderValue;
    }

    private readonly object _syncRoot = new();
    private readonly Dictionary<string, StoredSecret> _byVaultKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _countersByPrefix = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _reverseMap = new(StringComparer.Ordinal);

    private readonly HashSet<string> _discoveredInternalDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _discoveredHostnames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _discoveredUsernames = new(StringComparer.Ordinal);

    public int Count
    {
        get
        {
            lock (_syncRoot)
            {
                return _byVaultKey.Count;
            }
        }
    }

    /// <summary>
    /// Возвращает существующую или регистрирует новую детерминированную запись в рамках сессии.
    /// </summary>
    public StoredSecret GetOrRegister(SecretCategory category, string originalValue, string? customPrefix = null)
    {
        ArgumentNullException.ThrowIfNull(originalValue);

        string prefix = string.IsNullOrWhiteSpace(customPrefix)
            ? category.GetDefaultPrefix()
            : SecretMatch.NormalizePrefix(customPrefix);

        string normalizedValue = category.NormalizeForVault(originalValue);
        string vaultKey = $"{prefix}\u001F{normalizedValue}";

        lock (_syncRoot)
        {
            if (_byVaultKey.TryGetValue(vaultKey, out StoredSecret? existing))
                return existing;

            int nextIndex = _countersByPrefix.TryGetValue(prefix, out int current) ? current + 1 : 1;
            _countersByPrefix[prefix] = nextIndex;

            string placeholder = FakeValueGenerator.GeneratePlaceholder(category, nextIndex, customPrefix);
            string validSyntax = FakeValueGenerator.GenerateValidSyntax(category, nextIndex, customPrefix);

            var created = new StoredSecret
            {
                VaultKey = vaultKey,
                Category = category,
                Prefix = prefix,
                Index = nextIndex,
                OriginalValue = originalValue,
                PlaceholderValue = placeholder,
                ValidSyntaxValue = validSyntax
            };

            _byVaultKey[vaultKey] = created;
            _reverseMap[placeholder] = originalValue;
            _reverseMap[validSyntax] = originalValue;

            return created;
        }
    }

    public void AddDiscoveredInternalDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return;

        lock (_syncRoot)
        {
            _discoveredInternalDomains.Add(domain.Trim().Trim('.'));
        }
    }

    public List<string> GetDiscoveredInternalDomainsSnapshot()
    {
        lock (_syncRoot)
        {
            return [.. _discoveredInternalDomains];
        }
    }

    public void AddDiscoveredHostname(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname))
            return;

        lock (_syncRoot)
        {
            _discoveredHostnames.Add(hostname.Trim());
        }
    }

    public List<string> GetDiscoveredHostnamesSnapshot()
    {
        lock (_syncRoot)
        {
            return [.. _discoveredHostnames];
        }
    }

    public void AddDiscoveredUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username) || username.Length < 3)
            return;

        lock (_syncRoot)
        {
            _discoveredUsernames.Add(username);
        }
    }

    public List<string> GetDiscoveredUsernamesSnapshot()
    {
        lock (_syncRoot)
        {
            return [.. _discoveredUsernames];
        }
    }

    /// <summary>
    /// Возвращает снимок всех пар (ReplacedValue -&gt; OriginalValue) для десанитизации.
    /// </summary>
    public IReadOnlyDictionary<string, string> GetReverseMappingsSnapshot()
    {
        lock (_syncRoot)
        {
            return new Dictionary<string, string>(_reverseMap, StringComparer.Ordinal);
        }
    }

    /// <summary>
    /// Полностью очищает сессионную таблицу соответствий, контекстные сущности и сбрасывает счётчики индексов.
    /// </summary>
    public void Clear()
    {
        lock (_syncRoot)
        {
            _byVaultKey.Clear();
            _countersByPrefix.Clear();
            _reverseMap.Clear();
            _discoveredInternalDomains.Clear();
            _discoveredHostnames.Clear();
            _discoveredUsernames.Clear();
        }
    }
}