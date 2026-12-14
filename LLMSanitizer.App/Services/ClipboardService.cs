using System.Buffers;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Мгновенная неблокирующая работа с системным буфером обмена через нативный Win32 API
/// (без подвисаний OLE/OleFlushClipboard и без Thread.Sleep на UI-потоке),
/// а также чтение текстовых файлов с автоопределением кодировки UTF-8 / Windows-1251.
/// </summary>
public static class ClipboardService
{
    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;

    private static readonly Encoding StrictUtf8 = new UTF8Encoding(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    static ClipboardService()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public static bool TryGetText(out string text)
    {
        text = string.Empty;

        if (TryGetTextWin32(out string win32Text))
        {
            text = win32Text;
            return !string.IsNullOrEmpty(text);
        }

        // Мягкий неблокирующий fallback на WPF Clipboard
        try
        {
            if (System.Windows.Clipboard.ContainsText())
            {
                text = System.Windows.Clipboard.GetText() ?? string.Empty;
                return !string.IsNullOrEmpty(text);
            }
        }
        catch
        {
        }

        return false;
    }

    public static bool TrySetText(string? text)
    {
        string value = text ?? string.Empty;

        // Основной быстрый путь через нативный Win32 API (< 0.1 мс, без OLE flush)
        if (TrySetTextWin32(value))
            return true;

        // Мягкий fallback без синхронного OleFlushClipboard (copy: false)
        try
        {
            System.Windows.Clipboard.SetDataObject(value, copy: false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryGetTextWin32(out string text)
    {
        text = string.Empty;

        if (!IsClipboardFormatAvailable(CfUnicodeText))
            return false;

        if (!OpenClipboard(IntPtr.Zero))
            return false;

        try
        {
            IntPtr hData = GetClipboardData(CfUnicodeText);
            if (hData == IntPtr.Zero)
                return false;

            IntPtr locked = GlobalLock(hData);
            if (locked == IntPtr.Zero)
                return false;

            try
            {
                text = Marshal.PtrToStringUni(locked) ?? string.Empty;
                return true;
            }
            finally
            {
                GlobalUnlock(hData);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool TrySetTextWin32(string text)
    {
        if (!OpenClipboard(IntPtr.Zero))
            return false;

        IntPtr hGlobal = IntPtr.Zero;
        try
        {
            if (!EmptyClipboard())
                return false;

            nuint byteCount = (nuint)((text.Length + 1L) * sizeof(char));
            hGlobal = GlobalAlloc(GmemMoveable, byteCount);
            if (hGlobal == IntPtr.Zero)
                return false;

            IntPtr locked = GlobalLock(hGlobal);
            if (locked == IntPtr.Zero)
                return false;

            try
            {
                CopyStringToUnmanagedUnicode(text, locked);
            }
            finally
            {
                GlobalUnlock(hGlobal);
            }

            if (SetClipboardData(CfUnicodeText, hGlobal) == IntPtr.Zero)
                return false;

            // После успешного SetClipboardData памятью владеет ОС Windows
            hGlobal = IntPtr.Zero;
            return true;
        }
        finally
        {
            if (hGlobal != IntPtr.Zero)
                GlobalFree(hGlobal);

            CloseClipboard();
        }
    }

    private static void CopyStringToUnmanagedUnicode(string source, IntPtr destination)
    {
        const int chunkSize = 4096;
        if (source.Length > 0)
        {
            char[] rent = ArrayPool<char>.Shared.Rent(Math.Min(chunkSize, source.Length));
            try
            {
                int offset = 0;
                while (offset < source.Length)
                {
                    int take = Math.Min(rent.Length, source.Length - offset);
                    source.CopyTo(offset, rent, 0, take);
                    Marshal.Copy(rent, 0, IntPtr.Add(destination, offset * sizeof(char)), take);
                    offset += take;
                }
            }
            finally
            {
                ArrayPool<char>.Shared.Return(rent);
            }
        }

        // Завершающий нулевой символ UTF-16 ('\0')
        Marshal.WriteInt16(IntPtr.Add(destination, source.Length * sizeof(char)), 0);
    }

    /// <summary>
    /// Читает файл с диска, автоматически определяя BOM, UTF-8 или Windows-1251.
    /// </summary>
    public static (string Content, string EncodingName) ReadFileWithAutoEncoding(string filePath)
    {
        byte[] bytes = File.ReadAllBytes(filePath);
        if (bytes.Length == 0)
            return (string.Empty, "UTF-8");

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return (Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3), "UTF-8 (BOM)");

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return (Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2), "UTF-16 LE");

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return (Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2), "UTF-16 BE");

        try
        {
            string utf8Content = StrictUtf8.GetString(bytes);
            return (utf8Content, "UTF-8");
        }
        catch (DecoderFallbackException)
        {
            Encoding win1251 = Encoding.GetEncoding(1251);
            return (win1251.GetString(bytes), "Windows-1251");
        }
    }
}