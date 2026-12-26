using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Resources;
using LLMSanitizer.App.Localization;
using Drawing = System.Drawing;
using Drawing2D = System.Drawing.Drawing2D;
using Forms = System.Windows.Forms;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Сервис иконки в системном трее (NotifyIcon), загружающий единую иконку приложения из ресурса app.ico
/// (с безопасным fallback на программную генерацию в памяти).
/// </summary>
public sealed class TrayService : IDisposable
{
    private const string AppIconPackUri = "pack://application:,,,/Assets/app.ico";

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private readonly Drawing.Icon _trayIcon;
    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Forms.ContextMenuStrip _menu;
    private readonly Forms.ToolStripMenuItem _openItem;
    private readonly Forms.ToolStripMenuItem _sanitizeItem;
    private readonly Forms.ToolStripMenuItem _restoreItem;
    private readonly Forms.ToolStripMenuItem _exitItem;

    public ImageSource WindowIconSource { get; }

    public event Action? OpenRequested;
    public event Action? QuickSanitizeRequested;
    public event Action? QuickRestoreRequested;
    public event Action? ExitRequested;

    public TrayService()
    {
        (_trayIcon, WindowIconSource) = LoadAppIconsOrFallback();

        _menu = new Forms.ContextMenuStrip();

        _openItem = new Forms.ToolStripMenuItem
        {
            Font = new Drawing.Font(_menu.Font, Drawing.FontStyle.Bold)
        };
        _openItem.Click += (_, _) => OpenRequested?.Invoke();

        _sanitizeItem = new Forms.ToolStripMenuItem();
        _sanitizeItem.Click += (_, _) => QuickSanitizeRequested?.Invoke();

        _restoreItem = new Forms.ToolStripMenuItem();
        _restoreItem.Click += (_, _) => QuickRestoreRequested?.Invoke();

        _exitItem = new Forms.ToolStripMenuItem();
        _exitItem.Click += (_, _) => ExitRequested?.Invoke();

        _menu.Items.Add(_openItem);
        _menu.Items.Add(_sanitizeItem);
        _menu.Items.Add(_restoreItem);
        _menu.Items.Add(new Forms.ToolStripSeparator());
        _menu.Items.Add(_exitItem);

        _notifyIcon = new Forms.NotifyIcon
        {
            Icon = _trayIcon,
            ContextMenuStrip = _menu,
            Visible = true
        };

        ApplyLocalization();
        LocalizationService.LanguageChanged += ApplyLocalization;

        _notifyIcon.MouseDoubleClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left)
                OpenRequested?.Invoke();
        };
    }

    public void ApplyLocalization()
    {
        _openItem.Text = LocalizationService.Get("Loc.Tray.Open");
        _sanitizeItem.Text = LocalizationService.Get("Loc.Tray.QuickSanitize");
        _restoreItem.Text = LocalizationService.Get("Loc.Tray.QuickRestore");
        _exitItem.Text = LocalizationService.Get("Loc.Common.Exit");

        string tooltip = LocalizationService.Get("Loc.Tray.Tooltip");
        _notifyIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip[..63];
    }

    public void ShowBalloon(string title, string message, bool isWarning = false)
    {
        if (!_notifyIcon.Visible)
            return;

        _notifyIcon.ShowBalloonTip(
            timeout: 2500,
            tipTitle: title,
            tipText: message,
            tipIcon: isWarning ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }

    private static (Drawing.Icon TrayIcon, ImageSource WpfIcon) LoadAppIconsOrFallback()
    {
        try
        {
            var iconUri = new Uri(AppIconPackUri, UriKind.Absolute);
            StreamResourceInfo? resourceInfo = Application.GetResourceStream(iconUri);
            if (resourceInfo?.Stream is not null)
            {
                using Stream stream = resourceInfo.Stream;
                Drawing.Size desiredTraySize = Forms.SystemInformation.SmallIconSize;
                if (desiredTraySize.Width <= 0 || desiredTraySize.Height <= 0)
                    desiredTraySize = new Drawing.Size(16, 16);

                var trayIcon = new Drawing.Icon(stream, desiredTraySize);
                try
                {
                    BitmapFrame wpfIcon = BitmapFrame.Create(iconUri);
                    if (wpfIcon.CanFreeze && !wpfIcon.IsFrozen)
                        wpfIcon.Freeze();

                    return (trayIcon, wpfIcon);
                }
                catch
                {
                    trayIcon.Dispose();
                    throw;
                }
            }
        }
        catch
        {
            // Безопасный откат к программно генерируемой иконке при недоступности ресурса
        }

        return CreateInMemoryAppIcons();
    }

    private static (Drawing.Icon TrayIcon, ImageSource WpfIcon) CreateInMemoryAppIcons()
    {
        using var bmp = new Drawing.Bitmap(16, 16, Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = Drawing2D.SmoothingMode.AntiAlias;
            g.Clear(Drawing.Color.Transparent);

            // Щит / плашка с буквой S
            using var bgBrush = new Drawing.SolidBrush(Drawing.Color.FromArgb(255, 29, 99, 184));
            using var borderPen = new Drawing.Pen(Drawing.Color.FromArgb(255, 110, 175, 255), 1f);
            g.FillRectangle(bgBrush, 1, 1, 14, 14);
            g.DrawRectangle(borderPen, 1, 1, 13, 13);

            using var font = new Drawing.Font("Consolas", 9.5f, Drawing.FontStyle.Bold, Drawing.GraphicsUnit.Pixel);
            using var fgBrush = new Drawing.SolidBrush(Drawing.Color.White);
            var format = new Drawing.StringFormat
            {
                Alignment = Drawing.StringAlignment.Center,
                LineAlignment = Drawing.StringAlignment.Center
            };
            g.DrawString("S", font, fgBrush, new Drawing.RectangleF(0.5f, 1f, 15f, 15f), format);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tempIcon = Drawing.Icon.FromHandle(hIcon);
            var managedIcon = (Drawing.Icon)tempIcon.Clone();

            BitmapSource wpfSource = Imaging.CreateBitmapSourceFromHIcon(
                hIcon,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            wpfSource.Freeze();

            return (managedIcon, wpfSource);
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        LocalizationService.LanguageChanged -= ApplyLocalization;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _menu.Dispose();
        _trayIcon.Dispose();
    }
}