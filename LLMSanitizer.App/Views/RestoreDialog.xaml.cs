using System.Windows;
using System.Windows.Controls;
using LLMSanitizer.App.Services;
using LLMSanitizer.Core.Engine;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Диалог обратимой десанитизации ответа ИИ по текущей сессионной таблице SessionVault.
/// </summary>
public partial class RestoreDialog : Window
{
    private readonly SessionVault _vault;
    private readonly IReadOnlyDictionary<string, string> _reverseMap;
    private int _copyFeedbackVersion;
    private bool _isClosed;

    public RestoreDialog()
    {
        InitializeComponent();

        _vault = App.CurrentApp.Pipeline.Vault;
        _reverseMap = _vault.GetReverseMappingsSnapshot();

        double dipSize = Math.Round(App.CurrentApp.Config.EditorFontSize * (96.0 / 72.0), 1);
        AiInputBox.FontSize = dipSize;
        RestoredOutputBox.FontSize = dipSize;

        VaultCountText.Text = $"Уникальных секретов в RAM: {_vault.Count}";
        RestoreStatusText.Text = _vault.Count == 0
            ? "Внимание: карта замен текущей сессии пуста. Сначала выполните очистку исходного текста."
            : "Замены выполняются в порядке убывания длины ключа (защита от коллизий <IP_1> и <IP_10>).";

        Loaded += (_, _) => AiInputBox.Focus();
        Closed += (_, _) => _isClosed = true;
    }

    private void PasteAiBtn_Click(object sender, RoutedEventArgs e)
    {
        if (ClipboardService.TryGetText(out string clipText))
        {
            AiInputBox.Text = clipText;
        }
    }

    private void ClearAiBtn_Click(object sender, RoutedEventArgs e)
    {
        AiInputBox.Clear();
        RestoredOutputBox.Clear();
    }

    private void AiInputBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        string input = AiInputBox.Text;
        if (string.IsNullOrEmpty(input))
        {
            RestoredOutputBox.Text = string.Empty;
            return;
        }

        string restored = DeSanitizer.Restore(input, _reverseMap);
        RestoredOutputBox.Text = restored;

        bool hasChanges = !string.Equals(input, restored, StringComparison.Ordinal);
        RestoreStatusText.Text = hasChanges
            ? "Оригинальные значения успешно подставлены."
            : "Плейсхолдеры или RFC-фейки текущей сессии во введённом тексте не обнаружены.";
    }

    private async void CopyRestoredBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!ClipboardService.TrySetText(RestoredOutputBox.Text))
            return;

        int myVersion = ++_copyFeedbackVersion;
        CopiedLabel.Visibility = Visibility.Visible;

        await Task.Delay(1500);

        if (!_isClosed && myVersion == _copyFeedbackVersion)
        {
            CopiedLabel.Visibility = Visibility.Collapsed;
        }
    }

    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();
}