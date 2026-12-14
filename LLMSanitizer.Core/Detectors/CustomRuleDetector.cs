using System.Text.RegularExpressions;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Пользовательские правила»):
/// - Ручные маскировки текущей сессии (Ctrl+M) с наивысшим приоритетом ManualRule.
/// - Пользовательские регулярные выражения (CustomRule) с приоритетом CustomRegex.
/// </summary>
public sealed class CustomRuleDetector : ISecretDetector
{
    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableCustomRules)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        DetectManualSecrets(context, results);
        DetectCustomRegexRules(context, results);
    }

    private static void DetectManualSecrets(DetectionContext context, List<SecretMatch> results)
    {
        List<string> manualSecrets = context.Options.ManualSecrets;
        if (manualSecrets.Count == 0)
            return;

        string input = context.Input;

        foreach (string secret in manualSecrets)
        {
            if (string.IsNullOrEmpty(secret))
                continue;

            if (context.Options.SessionExcludedValues.Contains(secret))
                continue;

            int searchFrom = 0;
            while (searchFrom <= input.Length - secret.Length)
            {
                int idx = input.IndexOf(secret, searchFrom, StringComparison.Ordinal);
                if (idx < 0)
                    break;

                results.Add(new SecretMatch(
                    idx,
                    secret.Length,
                    secret,
                    SecretCategory.Custom,
                    MatchPriority.ManualRule,
                    "CUSTOM"));

                searchFrom = idx + secret.Length;
            }
        }
    }

    private static void DetectCustomRegexRules(DetectionContext context, List<SecretMatch> results)
    {
        List<CustomRule> rules = context.Options.CustomRules;
        if (rules.Count == 0)
            return;

        string input = context.Input;

        foreach (CustomRule rule in rules)
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            if (!rule.IsEnabled)
                continue;

            Regex? regex = rule.GetCompiledRegex();
            if (regex is null)
                continue;

            string prefix = string.IsNullOrWhiteSpace(rule.PlaceholderPrefix)
                ? "CUSTOM"
                : rule.PlaceholderPrefix;

            try
            {
                foreach (Match m in regex.Matches(input))
                {
                    if (m.Length <= 0)
                        continue;

                    string val = m.Value;
                    if (context.ShouldSkipValue(val))
                        continue;

                    results.Add(new SecretMatch(
                        m.Index,
                        m.Length,
                        val,
                        SecretCategory.Custom,
                        MatchPriority.CustomRegex,
                        prefix));
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }
    }
}