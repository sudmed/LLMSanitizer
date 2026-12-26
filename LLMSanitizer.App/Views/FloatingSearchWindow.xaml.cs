using System.ComponentModel;
using System.Windows;
using LLMSanitizer.App.Controls;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Открепляемое плавающее окно поиска (Owner = MainWindow, Topmost = false:
/// всегда поверх главного окна приложения, сворачивается вместе с ним и не перекрывает другие программы).
/// </summary>
public partial class FloatingSearchWindow : Window
{
    public bool IsProgrammaticClose { get; set; }

    public event Action? ClosedByUser;

    public FloatingSearchWindow()
    {
        InitializeComponent();
        Closing += FloatingSearchWindow_Closing;
    }

    public void AttachPanel(SearchPanelControl panel)
    {
        PanelHost.Child = panel;
    }

    public void DetachPanel()
    {
        PanelHost.Child = null;
    }

    private void FloatingSearchWindow_Closing(object? sender, CancelEventArgs e)
    {
        DetachPanel();

        if (!IsProgrammaticClose)
        {
            ClosedByUser?.Invoke();
        }
    }
}
