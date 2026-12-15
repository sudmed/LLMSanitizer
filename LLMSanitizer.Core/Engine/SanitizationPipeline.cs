using System.Diagnostics;
using System.Text;
using LLMSanitizer.Core.Detectors;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Главный 3-слойный конвейер санитизации текста.
/// Объединяет Слой 1 (Key-Value/Context), Слой 2 (Regex + Validators) и Слой 3 (Shannon Entropy),
/// разрешает пересечения через OverlapResolver и детерминированно формирует замену через SessionVault.
/// </summary>
public sealed class SanitizationPipeline
{
    private readonly SessionVault _vault;
    private readonly Lazy<IReadOnlyList<ISecretDetector>> _lazyDetectors;
    private int _isWarmedUp;

    public SessionVault Vault => _vault;

    public SanitizationPipeline(SessionVault? vault = null)
    {
        _vault = vault ?? new SessionVault();

        // Ленивая инициализация детекторов обеспечивает мгновенный холодный старт UI окна
        _lazyDetectors = new Lazy<IReadOnlyList<ISecretDetector>>(
            static () =>
            [
                new CustomRuleDetector(),
                new KeyValueDetector(),
                new TokenDetector(),
                new NetworkDetector(),
                new DomainDetector(),
                new PiiDetector(),
                new EntropyDetector()
            ],
            LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <summary>
    /// Фоновый прогрев скомпилированных Regex-детекторов и JIT без влияния на рабочую SessionVault.
    /// </summary>
    public void Warmup()
    {
        if (Interlocked.Exchange(ref _isWarmedUp, 1) != 0)
            return;

        IReadOnlyList<ISecretDetector> detectors = _lazyDetectors.Value;
        var dummyOptions = new SanitizeOptions { EnableEntropy = true };
        var dummyAllowlist = new Allowlist(dummyOptions.AllowlistItems);
        var dummyVault = new SessionVault();
        const string sample = "init ip=192.168.1.1 host=srv.lan key=sk-1234567890abcdefghijklmno";

        var ctx = new DetectionContext
        {
            Input = sample,
            Options = dummyOptions,
            Allowlist = dummyAllowlist,
            Vault = dummyVault,
            SafeAllowlistedUrlSpans = [],
            CancellationToken = CancellationToken.None
        };

        var scratch = new List<SecretMatch>(8);
        foreach (ISecretDetector detector in detectors)
        {
            detector.Detect(ctx, scratch);
        }

        _ = OverlapResolver.Resolve(scratch);
    }

    /// <summary>
    /// Асинхронный запуск санитизации в фоновом потоке с поддержкой CancellationToken.
    /// </summary>
    public Task<SanitizeResult> SanitizeAsync(
        string? input,
        SanitizeOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => Sanitize(input, options, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Синхронный запуск 3-слойного конвейера санитизации.
    /// </summary>
    public SanitizeResult Sanitize(
        string? input,
        SanitizeOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new SanitizeOptions();

        if (string.IsNullOrEmpty(input))
            return SanitizeResult.Empty(options.ReplacementStyle);

        var sw = Stopwatch.StartNew();

        int[] lineBreakOffsets = BuildLineBreakOffsets(input);
        int lineCount = lineBreakOffsets.Length + 1;

        var allowlist = new Allowlist(options.AllowlistItems);
        List<(int Start, int End)> safeUrlSpans = UrlSafetyHelper.FindSafeAllowlistedUrlSpans(input, allowlist);

        var context = new DetectionContext
        {
            Input = input,
            Options = options,
            Allowlist = allowlist,
            Vault = _vault,
            SafeAllowlistedUrlSpans = safeUrlSpans,
            CancellationToken = cancellationToken
        };

        IReadOnlyList<ISecretDetector> detectors = _lazyDetectors.Value;
        Interlocked.Exchange(ref _isWarmedUp, 1);

        var candidates = new List<SecretMatch>(64);
        foreach (ISecretDetector detector in detectors)
        {
            cancellationToken.ThrowIfCancellationRequested();
            detector.Detect(context, candidates);
        }

        cancellationToken.ThrowIfCancellationRequested();
        List<SecretMatch> resolved = OverlapResolver.Resolve(candidates);

        if (resolved.Count == 0)
        {
            sw.Stop();
            return new SanitizeResult
            {
                OriginalText = input,
                SanitizedText = input,
                ReplacementStyle = options.ReplacementStyle,
                Matches = [],
                VaultEntries = [],
                TotalReplacementsCount = 0,
                UniqueReplacementsCount = 0,
                LineCount = lineCount,
                ElapsedMilliseconds = sw.Elapsed.TotalMilliseconds,
                ChangedLineNumbers = new HashSet<int>()
            };
        }

        var sb = new StringBuilder(input.Length + 128);
        var finalMatches = new List<SanitizedMatch>(resolved.Count);
        var changedLines = new HashSet<int>();
        var vaultAggregates = new Dictionary<string, VaultAggregate>(StringComparer.Ordinal);
        var vaultOrder = new List<string>();

        int cursor = 0;
        int totalActiveReplacements = 0;

        foreach (SecretMatch match in resolved)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (match.Start > cursor)
                sb.Append(input, cursor, match.Start - cursor);

            SessionVault.StoredSecret stored = _vault.GetOrRegister(
                match.Category,
                match.OriginalValue,
                match.CustomPrefix);

            bool isEnabled = !options.DisabledVaultKeys.Contains(stored.VaultKey);
            string targetReplacement = stored.GetReplacement(options.ReplacementStyle);
            string writtenText = isEnabled ? targetReplacement : match.OriginalValue;

            int replacedStart = sb.Length;
            sb.Append(writtenText);
            int replacedLength = writtenText.Length;

            int startLine = GetLineNumberOneBased(lineBreakOffsets, match.Start);
            int endLine = GetLineNumberOneBased(lineBreakOffsets, Math.Max(match.Start, match.End - 1));

            if (isEnabled)
            {
                totalActiveReplacements++;
                for (int line = startLine; line <= endLine; line++)
                    changedLines.Add(line);
            }

            finalMatches.Add(new SanitizedMatch
            {
                OriginalStart = match.Start,
                OriginalLength = match.Length,
                ReplacedStart = replacedStart,
                ReplacedLength = replacedLength,
                LineNumber = startLine,
                OriginalValue = match.OriginalValue,
                ReplacedValue = targetReplacement,
                Category = match.Category,
                Priority = match.Priority,
                VaultKey = stored.VaultKey,
                IsEnabled = isEnabled
            });

            if (!vaultAggregates.TryGetValue(stored.VaultKey, out VaultAggregate? agg))
            {
                agg = new VaultAggregate
                {
                    Stored = stored,
                    Count = 1,
                    IsEnabled = isEnabled,
                    FirstOriginalOffset = match.Start,
                    FirstReplacedOffset = replacedStart,
                    FirstLineNumber = startLine
                };
                vaultAggregates[stored.VaultKey] = agg;
                vaultOrder.Add(stored.VaultKey);
            }
            else
            {
                agg.Count++;
            }

            cursor = match.End;
        }

        if (cursor < input.Length)
            sb.Append(input, cursor, input.Length - cursor);

        var vaultEntries = new List<VaultEntry>(vaultOrder.Count);
        int uniqueActiveCount = 0;

        foreach (string key in vaultOrder)
        {
            VaultAggregate agg = vaultAggregates[key];
            if (agg.IsEnabled)
                uniqueActiveCount++;

            vaultEntries.Add(new VaultEntry
            {
                VaultKey = agg.Stored.VaultKey,
                Category = agg.Stored.Category,
                Index = agg.Stored.Index,
                Prefix = agg.Stored.Prefix,
                OriginalValue = agg.Stored.OriginalValue,
                PlaceholderValue = agg.Stored.PlaceholderValue,
                ValidSyntaxValue = agg.Stored.ValidSyntaxValue,
                ReplacedValue = agg.Stored.GetReplacement(options.ReplacementStyle),
                Count = agg.Count,
                IsEnabled = agg.IsEnabled,
                FirstOriginalOffset = agg.FirstOriginalOffset,
                FirstReplacedOffset = agg.FirstReplacedOffset,
                FirstLineNumber = agg.FirstLineNumber
            });
        }

        string sanitizedText = sb.ToString();
        sw.Stop();

        return new SanitizeResult
        {
            OriginalText = input,
            SanitizedText = sanitizedText,
            ReplacementStyle = options.ReplacementStyle,
            Matches = finalMatches,
            VaultEntries = vaultEntries,
            TotalReplacementsCount = totalActiveReplacements,
            UniqueReplacementsCount = uniqueActiveCount,
            LineCount = lineCount,
            ElapsedMilliseconds = sw.Elapsed.TotalMilliseconds,
            ChangedLineNumbers = changedLines
        };
    }

    private sealed class VaultAggregate
    {
        public required SessionVault.StoredSecret Stored { get; init; }
        public int Count { get; set; }
        public bool IsEnabled { get; init; }
        public int FirstOriginalOffset { get; init; }
        public int FirstReplacedOffset { get; init; }
        public int FirstLineNumber { get; init; }
    }

    private static int[] BuildLineBreakOffsets(string text)
    {
        var breaks = new List<int>(Math.Max(16, text.Length / 48));
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '\n')
                breaks.Add(i);
        }

        return breaks.ToArray();
    }

    private static int GetLineNumberOneBased(int[] lineBreakOffsets, int charOffset)
    {
        if (lineBreakOffsets.Length == 0)
            return 1;

        int idx = Array.BinarySearch(lineBreakOffsets, charOffset);
        if (idx >= 0)
            return idx + 1;

        return (~idx) + 1;
    }
}