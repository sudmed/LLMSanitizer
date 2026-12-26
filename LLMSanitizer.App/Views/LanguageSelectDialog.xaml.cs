using System.Windows;
using System.Windows.Input;
using LLMSanitizer.Core.Localization;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Компактный диалог выбора языка интерфейса при первом запуске на нерусских системах
/// (или при запуске с аргументом --choose-language).
/// </summary>
public partial class LanguageSelectDialog : Window
{
    public string SelectedLanguage { get; private set; } = CoreLocalization.English;

    public LanguageSelectDialog()
    {
        InitializeComponent();
        Loaded += (_, _) => EnglishBtn.Focus();
    }

    private void EnglishBtn_Click(object sender, RoutedEventArgs e)
    {
        SelectedLanguage = CoreLocalization.English;
        DialogResult = true;
        Close();
    }

    private void RussianBtn_Click(object sender, RoutedEventArgs e)
    {
        SelectedLanguage = CoreLocalization.Russian;
        DialogResult = true;
        Close();
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            SelectedLanguage = CoreLocalization.English;
            Close();
        }
    }
}
