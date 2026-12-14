using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using LLMSanitizer.App.Services;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Окно настроек LLMSanitizer (4 вкладки: Общие, Белый список, Свои правила и домены, Продвинутые).
/// </summary>
public partial class SettingsWindow : Window
{
    private readonly App _app;
    private readonly ObservableCollection<string> _allowlist = [];
    private readonly ObservableCollection<string> _customDomains = [];
    private readonly ObservableCollection<CustomRule> _customRules = [];

    public SettingsWindow()
    {
        _app = App.CurrentApp;
        InitializeComponent();

        PopulateStaticChoices();
        LoadValuesFromConfig(_app.Config);
    }

    private void PopulateStaticChoices()
    {
        var keys = new List<string>();
        for (char c = 'A'; c <= 'Z'; c++)
            keys.Add(c.ToString());
        for (int d = 0; d <= 9; d++)
            keys.Add($"D{d}");
        for (int f = 1; f <= 12; f++)
            keys.Add($"F{f}");

        HkKeyCombo.ItemsSource = keys;
        FontSizeCombo.ItemsSource = new[] { "8", "9", "10", "11", "12", "13", "14", "16", "18", "20" };

        AllowlistBox.ItemsSource = _allowlist;
        CustomDomainsList.ItemsSource = _customDomains;
        CustomRulesGrid.ItemsSource = _customRules;
    }

    private void LoadValuesFromConfig(AppConfig cfg)
    {
        // Вкладка 1: Общие
        HkCtrlCheck.IsChecked = cfg.HotkeyCtrl;
        HkAltCheck.IsChecked = cfg.HotkeyAlt;
        HkShiftCheck.IsChecked = cfg.HotkeyShift;
        HkWinCheck.IsChecked = cfg.HotkeyWin;

        string keyUpper = string.IsNullOrWhiteSpace(cfg.HotkeyKey) ? "S" : cfg.HotkeyKey.Trim().ToUpperInvariant();
        HkKeyCombo.SelectedItem = HkKeyCombo.Items.Contains(keyUpper) ? keyUpper : "S";

        AutoStartCheck.IsChecked = ConfigService.IsWindowsAutoStartEnabled();
        MinimizeOnCopyCheck.IsChecked = cfg.MinimizeToTrayOnCopy;
        StartMinimizedCheck.IsChecked = cfg.StartMinimizedToTray;

        string fontStr = ((int)Math.Round(cfg.EditorFontSize)).ToString(CultureInfo.InvariantCulture);
        FontSizeCombo.SelectedItem = FontSizeCombo.Items.Contains(fontStr) ? fontStr : "10";

        ConfigPathInfoText.Text = $"Файл настроек: {_app.ConfigService.ActiveConfigPath}";

        // Вкладка 2: Белый список
        _allowlist.Clear();
        foreach (string item in cfg.AllowlistItems)
            _allowlist.Add(item);

        // Вкладка 3: Домены и пользовательские Regex
        MaskAllExternalDomainsCheck.IsChecked = cfg.MaskAllExternalDomains;
        _customDomains.Clear();
        foreach (string dom in cfg.CustomDomains)
            _customDomains.Add(dom);

        _customRules.Clear();
        foreach (CustomRule rule in cfg.CustomRules)
            _customRules.Add(rule.Clone());

        // Вкладка 4: Продвинутые
        HexThresholdBox.Text = cfg.HexEntropyThreshold.ToString("0.0#", CultureInfo.InvariantCulture);
        Base64ThresholdBox.Text = cfg.Base64EntropyThreshold.ToString("0.0#", CultureInfo.InvariantCulture);

        PiiEmailCheck.IsChecked = cfg.EnablePiiEmails;
        PiiPhoneCheck.IsChecked = cfg.EnablePiiPhones;
        PiiCardCheck.IsChecked = cfg.EnablePiiBankCards;
        PiiRuDocsCheck.IsChecked = cfg.EnablePiiRuDocuments;

        SensitiveKeysBox.Text = string.Join(Environment.NewLine, cfg.SensitiveKeys);
    }

    // ==================== ВКЛАДКА 1: ОБЩИЕ ====================

    private void ResetHotkeyBtn_Click(object sender, RoutedEventArgs e)
    {
        HkCtrlCheck.IsChecked = true;
        HkAltCheck.IsChecked = true;
        HkShiftCheck.IsChecked = false;
        HkWinCheck.IsChecked = false;
        HkKeyCombo.SelectedItem = "S";
    }

    // ==================== ВКЛАДКА 2: БЕЛЫЙ СПИСОК ====================

    private void AddAllowlistBtn_Click(object sender, RoutedEventArgs e) => AddAllowlistEntryFromInput();

    private void NewAllowlistBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            AddAllowlistEntryFromInput();
        }
    }

    private void AddAllowlistEntryFromInput()
    {
        string val = NewAllowlistBox.Text.Trim();
        if (string.IsNullOrEmpty(val))
            return;

        if (!_allowlist.Contains(val, StringComparer.OrdinalIgnoreCase))
            _allowlist.Add(val);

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

    // ==================== ВКЛАДКА 3: ДОМЕНЫ И СВОИ ПРАВИЛА ====================

    private void AddCustomDomainBtn_Click(object sender, RoutedEventArgs e) => AddCustomDomainFromInput();

    private void NewDomainBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            AddCustomDomainFromInput();
        }
    }

    private void AddCustomDomainFromInput()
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
            RegexValidationText.Text = "Введите регулярное выражение для проверки.";
            RegexValidationText.Foreground = TryFindResource("TextSecondaryBrush") as Brush ?? Brushes.Gray;
            AddRuleBtn.IsEnabled = false;
            UpdateRuleBtn.IsEnabled = false;
            return;
        }

        if (CustomRule.TryValidatePattern(pattern, out string? error))
        {
            RegexValidationText.Text = "✓ Регулярное выражение синтаксически корректно.";
            RegexValidationText.Foreground = TryFindResource("SuccessBrush") as Brush ?? Brushes.Green;
            AddRuleBtn.IsEnabled = true;
            UpdateRuleBtn.IsEnabled = CustomRulesGrid.SelectedItem is CustomRule;
        }
        else
        {
            RegexValidationText.Text = $"✗ Ошибка Regex: {error}";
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

        string name = string.IsNullOrWhiteSpace(RuleNameBox.Text) ? "Своё правило" : RuleNameBox.Text.Trim();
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

        selected.Name = string.IsNullOrWhiteSpace(RuleNameBox.Text) ? "Своё правило" : RuleNameBox.Text.Trim();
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

    // ==================== ВКЛАДКА 4: ПРОДВИНУТЫЕ ====================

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
                "Порог энтропии для Hex-строк должен быть числом от 1.5 до 4.0 (по умолчанию 3.3).",
                "Проверка настроек",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (!TryParseDoubleFlexible(Base64ThresholdBox.Text, out double b64Threshold) || b64Threshold is < 2.5 or > 6.0)
        {
            MessageBox.Show(
                this,
                "Порог энтропии для Base64 / Mixed должен быть числом от 2.5 до 6.0 (по умолчанию 4.2).",
                "Проверка настроек",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        bool hkCtrl = HkCtrlCheck.IsChecked == true;
        bool hkAlt = HkAltCheck.IsChecked == true;
        bool hkShift = HkShiftCheck.IsChecked == true;
        bool hkWin = HkWinCheck.IsChecked == true;
        if (!hkCtrl && !hkAlt && !hkShift && !hkWin)
        {
            MessageBox.Show(
                this,
                "Для глобального хоткея выберите хотя бы один модификатор (Ctrl, Alt, Shift или Win).",
                "Проверка хоткея",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        AppConfig cfg = _app.Config;

        cfg.HotkeyCtrl = hkCtrl;
        cfg.HotkeyAlt = hkAlt;
        cfg.HotkeyShift = hkShift;
        cfg.HotkeyWin = hkWin;
        cfg.HotkeyKey = HkKeyCombo.SelectedItem as string ?? "S";

        bool wantAutoStart = AutoStartCheck.IsChecked == true;
        ConfigService.SetWindowsAutoStart(wantAutoStart);
        cfg.AutoStartWithWindows = ConfigService.IsWindowsAutoStartEnabled();

        cfg.MinimizeToTrayOnCopy = MinimizeOnCopyCheck.IsChecked == true;
        cfg.StartMinimizedToTray = StartMinimizedCheck.IsChecked == true;

        if (double.TryParse(FontSizeCombo.SelectedItem as string, NumberStyles.Any, CultureInfo.InvariantCulture, out double fontPt))
            cfg.EditorFontSize = Math.Clamp(fontPt, 8.0, 26.0);

        cfg.AllowlistItems = [.. _allowlist];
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

        _app.HotkeyService.TryRegisterFromConfig(cfg);
        _app.SaveConfig();

        DialogResult = true;
        Close();
    }

    private void CancelBtn_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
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