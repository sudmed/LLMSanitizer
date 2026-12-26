using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using LLMSanitizer.App.Localization;
using LLMSanitizer.App.Services;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Localization;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Окно настроек LLMSanitizer (5 вкладок: Общие, Белый список, Чёрный список, Свои правила и домены, Продвинутые).
/// </summary>
public partial class SettingsWindow : Window
{
    private sealed record LanguageChoice(string Code, string DisplayName);

    private readonly App _app;
    private readonly ObservableCollection<string> _allowlist = [];
    private readonly ObservableCollection<string> _blacklist = [];
    private readonly ObservableCollection<string> _customDomains = [];
    private readonly ObservableCollection<CustomRule> _customRules = [];

    public SettingsWindow()
    {
        _app = App.CurrentApp;
        InitializeComponent();

        PopulateStaticChoices();
        ApplyLocalizedHeadersAndDefaults();
        LoadValuesFromConfig(_app.Config);
    }

    private void PopulateStaticChoices()
    {
        LanguageCombo.ItemsSource = new[]
        {
            new LanguageChoice(CoreLocalization.Russian, "Русский"),
            new LanguageChoice(CoreLocalization.English, "English")
        };

        FontSizeCombo.ItemsSource = new[] { "8", "9", "10", "11", "12", "13", "14", "16", "18", "20" };

        AllowlistBox.ItemsSource = _allowlist;
        BlacklistBox.ItemsSource = _blacklist;
        CustomDomainsList.ItemsSource = _customDomains;
        CustomRulesGrid.ItemsSource = _customRules;
    }

    private void ApplyLocalizedHeadersAndDefaults()
    {
        RuleColEnabled.Header = LocalizationService.Get("Loc.Settings.ColEnabled");
        RuleColName.Header = LocalizationService.Get("Loc.Settings.ColName");
        RuleColPattern.Header = LocalizationService.Get("Loc.Settings.ColPattern");
        RuleColPrefix.Header = LocalizationService.Get("Loc.Settings.ColPrefix");
        RuleNameBox.Text = LocalizationService.Get("Loc.Settings.DefaultRuleName");
        RegexValidationText.Text = LocalizationService.Get("Loc.Settings.RegexEnterPrompt");
    }

    private void LoadValuesFromConfig(AppConfig cfg)
    {
        // Вкладка 1: Общие
        AutoStartCheck.IsChecked = ConfigService.IsWindowsAutoStartEnabled();
        MinimizeOnCopyCheck.IsChecked = cfg.MinimizeToTrayOnCopy;
        StartMinimizedCheck.IsChecked = cfg.StartMinimizedToTray;

        LanguageCombo.SelectedValue = CoreLocalization.Normalize(cfg.Language ?? LocalizationService.CurrentLanguage);

        string fontStr = ((int)Math.Round(cfg.EditorFontSize)).ToString(CultureInfo.InvariantCulture);
        FontSizeCombo.SelectedItem = FontSizeCombo.Items.Contains(fontStr) ? fontStr : "10";

        ConfigPathInfoText.Text = LocalizationService.Format("Loc.Settings.ConfigPathFmt", _app.ConfigService.ActiveConfigPath);

        // Вкладка 2: Белый список
        _allowlist.Clear();
        foreach (string item in cfg.AllowlistItems)
            _allowlist.Add(item);

        // Вкладка 3: Чёрный список
        _blacklist.Clear();
        foreach (string item in cfg.Blacklist)
            _blacklist.Add(item);

        // Вкладка 4: Домены и пользовательские Regex
        MaskAllExternalDomainsCheck.IsChecked = cfg.MaskAllExternalDomains;
        _customDomains.Clear();
        foreach (string dom in cfg.CustomDomains)
            _customDomains.Add(dom);

        _customRules.Clear();
        foreach (CustomRule rule in cfg.CustomRules)
            _customRules.Add(rule.Clone());

        // Вкладка 5: Продвинутые
        HexThresholdBox.Text = cfg.HexEntropyThreshold.ToString("0.0#", CultureInfo.InvariantCulture);
        Base64ThresholdBox.Text = cfg.Base64EntropyThreshold.ToString("0.0#", CultureInfo.InvariantCulture);

        PiiEmailCheck.IsChecked = cfg.EnablePiiEmails;
        PiiPhoneCheck.IsChecked = cfg.EnablePiiPhones;
        PiiCardCheck.IsChecked = cfg.EnablePiiBankCards;
        PiiRuDocsCheck.IsChecked = cfg.EnablePiiRuDocuments;

        SensitiveKeysBox.Text = string.Join(Environment.NewLine, cfg.SensitiveKeys);
    }

    // ==================== ВКЛАДКА 2: БЕЛЫЙ СПИСОК ====================

    private void AddAllowlistBtn_Click(object sender, RoutedEventArgs e)
    {
        string val = NewAllowlistBox.Text;
        if (string.IsNullOrWhiteSpace(val))
            return;

        string entry = val.Trim();
        RemoveIgnoreCase(_blacklist, entry);

        if (!_allowlist.Contains(entry, StringComparer.OrdinalIgnoreCase))
            _allowlist.Add(entry);

        NewAllowlistBox.Clear();
        NewAllowlistBox.Focus();
    }

    private void RemoveAllowlistBtn_Click(object sender, RoutedEventArgs e)
    {
        if (AllowlistBox.SelectedItem is string selected)
            _allowlist.Remove(selected);
    }

    private void ResetAllowlistBtn_Click(object sender, RoutedEventArgs e)
    {
        _allowlist.Clear();
        foreach (string def in Allowlist.GetDefaultItems())
            _allowlist.Add(def);
    }

    // ==================== ВКЛАДКА 3: ЧЁРНЫЙ СПИСОК ====================

    private void AddBlacklistBtn_Click(object sender, RoutedEventArgs e)
    {
        string val = NewBlacklistBox.Text;
        if (string.IsNullOrWhiteSpace(val))
            return;

        string entry = val.Trim();
        RemoveIgnoreCase(_allowlist, entry);

        if (!_blacklist.Contains(entry, StringComparer.OrdinalIgnoreCase))
            _blacklist.Add(entry);

        NewBlacklistBox.Clear();
        NewBlacklistBox.Focus();
    }

    private void RemoveBlacklistBtn_Click(object sender, RoutedEventArgs e)
    {
        if (BlacklistBox.SelectedItem is string selected)
            _blacklist.Remove(selected);
    }

    private void ClearBlacklistBtn_Click(object sender, RoutedEventArgs e)
    {
        _blacklist.Clear();
    }

    // ==================== ВКЛАДКА 4: ДОМЕНЫ И СВОИ ПРАВИЛА ====================

    private void AddCustomDomainBtn_Click(object sender, RoutedEventArgs e)
    {
        string dom = NewDomainBox.Text.Trim().TrimStart('.', '*');
        if (string.IsNullOrEmpty(dom))
            return;

        if (!_customDomains.Contains(dom, StringComparer.OrdinalIgnoreCase))
            _customDomains.Add(dom);

        NewDomainBox.Clear();
        NewDomainBox.Focus();
    }

    private void RemoveCustomDomainBtn_Click(object sender, RoutedEventArgs e)
    {
        if (CustomDomainsList.SelectedItem is string selected)
            _customDomains.Remove(selected);
    }

    private void CustomRulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CustomRulesGrid.SelectedItem is CustomRule rule)
        {
            RuleNameBox.Text = rule.Name;
            RulePrefixBox.Text = rule.PlaceholderPrefix;
            RulePatternBox.Text = rule.Pattern;
        }

        ValidateCurrentRulePattern();
    }

    private void RulePatternBox_TextChanged(object sender, TextChangedEventArgs e) => ValidateCurrentRulePattern();

    private void ValidateCurrentRulePattern()
    {
        string pattern = RulePatternBox.Text;
        if (string.IsNullOrWhiteSpace(pattern))
        {
            RegexValidationText.Text = LocalizationService.Get("Loc.Settings.RegexEnterPrompt");
            RegexValidationText.Foreground = TryFindResource("TextSecondaryBrush") as Brush ?? Brushes.Gray;
            AddRuleBtn.IsEnabled = false;
            UpdateRuleBtn.IsEnabled = false;
            return;
        }

        if (CustomRule.TryValidatePattern(pattern, out string? error))
        {
            RegexValidationText.Text = LocalizationService.Get("Loc.Settings.RegexValid");
            RegexValidationText.Foreground = TryFindResource("SuccessBrush") as Brush ?? Brushes.Green;
            AddRuleBtn.IsEnabled = true;
            UpdateRuleBtn.IsEnabled = CustomRulesGrid.SelectedItem is CustomRule;
        }
        else
        {
            RegexValidationText.Text = LocalizationService.Format("Loc.Settings.RegexInvalidFmt", error ?? string.Empty);
            RegexValidationText.Foreground = TryFindResource("DangerTextBrush") as Brush ?? Brushes.Red;
            AddRuleBtn.IsEnabled = false;
            UpdateRuleBtn.IsEnabled = false;
        }
    }

    private void AddRuleBtn_Click(object sender, RoutedEventArgs e)
    {
        string pattern = RulePatternBox.Text;
        if (!CustomRule.TryValidatePattern(pattern, out _))
            return;

        string name = string.IsNullOrWhiteSpace(RuleNameBox.Text)
            ? LocalizationService.Get("Loc.Settings.DefaultRuleName")
            : RuleNameBox.Text.Trim();
        string prefix = SecretMatch.NormalizePrefix(RulePrefixBox.Text);

        var created = new CustomRule
        {
            Name = name,
            Pattern = pattern,
            PlaceholderPrefix = prefix,
            IsEnabled = true
        };

        _customRules.Add(created);
        CustomRulesGrid.SelectedItem = created;
    }

    private void UpdateRuleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (CustomRulesGrid.SelectedItem is not CustomRule selected)
            return;

        string pattern = RulePatternBox.Text;
        if (!CustomRule.TryValidatePattern(pattern, out _))
            return;

        selected.Name = string.IsNullOrWhiteSpace(RuleNameBox.Text)
            ? LocalizationService.Get("Loc.Settings.DefaultRuleName")
            : RuleNameBox.Text.Trim();
        selected.Pattern = pattern;
        selected.PlaceholderPrefix = SecretMatch.NormalizePrefix(RulePrefixBox.Text);
        CustomRulesGrid.Items.Refresh();
    }

    private void DeleteRuleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (CustomRulesGrid.SelectedItem is CustomRule selected)
        {
            _customRules.Remove(selected);
            ValidateCurrentRulePattern();
        }
    }

    // ==================== ВКЛАДКА 5: ПРОДВИНУТЫЕ ====================

    private void ResetEntropyThresholdsBtn_Click(object sender, RoutedEventArgs e)
    {
        HexThresholdBox.Text = "3.3";
        Base64ThresholdBox.Text = "4.2";
    }

    private void ResetSensitiveKeysBtn_Click(object sender, RoutedEventArgs e)
    {
        SensitiveKeysBox.Text = string.Join(Environment.NewLine, SanitizeOptions.DefaultSensitiveKeys);
    }

    // ==================== СОХРАНЕНИЕ И ОТМЕНА ====================

    private void SaveBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!TryParseDoubleFlexible(HexThresholdBox.Text, out double hexThreshold) || hexThreshold is < 1.5 or > 4.0)
        {
            MessageBox.Show(
                this,
                LocalizationService.Get("Loc.Settings.HexThresholdError"),
                LocalizationService.Get("Loc.Settings.ValidationTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (!TryParseDoubleFlexible(Base64ThresholdBox.Text, out double b64Threshold) || b64Threshold is < 2.5 or > 6.0)
        {
            MessageBox.Show(
                this,
                LocalizationService.Get("Loc.Settings.Base64ThresholdError"),
                LocalizationService.Get("Loc.Settings.ValidationTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        AppConfig cfg = _app.Config;

        string selectedLang = CoreLocalization.Normalize(LanguageCombo.SelectedValue as string);
        bool languageChanged = !string.Equals(cfg.Language, selectedLang, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(LocalizationService.CurrentLanguage, selectedLang, StringComparison.OrdinalIgnoreCase);
        cfg.Language = selectedLang;

        bool wantAutoStart = AutoStartCheck.IsChecked == true;
        ConfigService.SetWindowsAutoStart(wantAutoStart);
        cfg.AutoStartWithWindows = ConfigService.IsWindowsAutoStartEnabled();

        cfg.MinimizeToTrayOnCopy = MinimizeOnCopyCheck.IsChecked == true;
        cfg.StartMinimizedToTray = StartMinimizedCheck.IsChecked == true;

        if (double.TryParse(FontSizeCombo.SelectedItem as string, NumberStyles.Any, CultureInfo.InvariantCulture, out double fontPt))
            cfg.EditorFontSize = Math.Clamp(fontPt, 8.0, 26.0);

        cfg.AllowlistItems = [.. _allowlist];
        cfg.Blacklist = [.. _blacklist];
        cfg.MaskAllExternalDomains = MaskAllExternalDomainsCheck.IsChecked == true;
        cfg.CustomDomains = [.. _customDomains];
        cfg.CustomRules = _customRules.Select(static r => r.Clone()).ToList();

        cfg.HexEntropyThreshold = hexThreshold;
        cfg.Base64EntropyThreshold = b64Threshold;
        cfg.EnablePiiEmails = PiiEmailCheck.IsChecked == true;
        cfg.EnablePiiPhones = PiiPhoneCheck.IsChecked == true;
        cfg.EnablePiiBankCards = PiiCardCheck.IsChecked == true;
        cfg.EnablePiiRuDocuments = PiiRuDocsCheck.IsChecked == true;

        List<string> parsedKeys = SensitiveKeysBox.Text
            .Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        cfg.SensitiveKeys = parsedKeys.Count > 0 ? parsedKeys : [.. SanitizeOptions.DefaultSensitiveKeys];

        _app.SaveConfig();

        if (languageChanged)
            LocalizationService.ApplyLanguage(selectedLang);

        DialogResult = true;
        Close();
    }

    private void CancelBtn_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private static void RemoveIgnoreCase(ObservableCollection<string> collection, string target)
    {
        for (int i = collection.Count - 1; i >= 0; i--)
        {
            if (string.Equals(collection[i], target, StringComparison.OrdinalIgnoreCase))
                collection.RemoveAt(i);
        }
    }

    private static bool TryParseDoubleFlexible(string? raw, out double value)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            value = 0;
            return false;
        }

        string normalized = raw.Trim().Replace(',', '.');
        return double.TryParse(normalized, NumberStyles.Float, CultureInfo.InvariantCulture, out value);
    }
}