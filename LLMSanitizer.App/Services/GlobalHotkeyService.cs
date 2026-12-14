using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Глобальный системный хоткей через нативный Win32 API (RegisterHotKey / UnregisterHotKey).
/// </summary>
public sealed class GlobalHotkeyService : IDisposable
{
    private const int HotkeyId = 0x5341;
    private const int WmHotkey = 0x0312;

    private const uint ModAlt = 0x0001;
    private const uint ModControl = 0x0002;
    private const uint ModShift = 0x0004;
    private const uint ModWin = 0x0008;
    private const uint ModNoRepeat = 0x4000;

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    private IntPtr _hwnd;
    private HwndSource? _hwndSource;
    private bool _isRegistered;

    public bool IsRegistered => _isRegistered;
    public event Action? HotkeyPressed;

    public void AttachWindow(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);

        if (_hwnd != IntPtr.Zero)
            return;

        _hwnd = new WindowInteropHelper(window).EnsureHandle();
        _hwndSource = HwndSource.FromHwnd(_hwnd);
        _hwndSource?.AddHook(WndProc);
    }

    public bool TryRegisterFromConfig(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        if (!TryParseKey(config.HotkeyKey, out Key key))
            key = Key.S;

        return TryRegister(config.HotkeyCtrl, config.HotkeyAlt, config.HotkeyShift, config.HotkeyWin, key);
    }

    public bool TryRegister(bool ctrl, bool alt, bool shift, bool win, Key key)
    {
        if (_hwnd == IntPtr.Zero)
            return false;

        Unregister();

        if (!ctrl && !alt && !shift && !win)
            return false;

        uint modifiers = ModNoRepeat;
        if (ctrl) modifiers |= ModControl;
        if (alt) modifiers |= ModAlt;
        if (shift) modifiers |= ModShift;
        if (win) modifiers |= ModWin;

        int vk = KeyInterop.VirtualKeyFromKey(key);
        if (vk <= 0)
            return false;

        _isRegistered = RegisterHotKey(_hwnd, HotkeyId, modifiers, (uint)vk);
        return _isRegistered;
    }

    public void Unregister()
    {
        if (_isRegistered && _hwnd != IntPtr.Zero)
        {
            UnregisterHotKey(_hwnd, HotkeyId);
            _isRegistered = false;
        }
    }

    public static bool TryParseKey(string? keyText, out Key key)
    {
        if (!string.IsNullOrWhiteSpace(keyText) &&
            Enum.TryParse(keyText.Trim(), ignoreCase: true, out key) &&
            key != Key.None)
        {
            return true;
        }

        key = Key.S;
        return false;
    }

    public static string FormatDisplay(AppConfig cfg)
    {
        var parts = new List<string>(5);
        if (cfg.HotkeyCtrl) parts.Add("Ctrl");
        if (cfg.HotkeyAlt) parts.Add("Alt");
        if (cfg.HotkeyShift) parts.Add("Shift");
        if (cfg.HotkeyWin) parts.Add("Win");
        parts.Add(string.IsNullOrWhiteSpace(cfg.HotkeyKey) ? "S" : cfg.HotkeyKey.ToUpperInvariant());
        return string.Join("+", parts);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmHotkey && wParam.ToInt32() == HotkeyId)
        {
            handled = true;
            HotkeyPressed?.Invoke();
        }

        return IntPtr.Zero;
    }

    public void Dispose()
    {
        Unregister();
        if (_hwndSource is not null)
        {
            _hwndSource.RemoveHook(WndProc);
            _hwndSource = null;
        }

        _hwnd = IntPtr.Zero;
    }
}