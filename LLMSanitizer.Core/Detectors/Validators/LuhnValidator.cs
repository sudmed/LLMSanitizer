namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Валидатор номеров банковских карт (15–19 цифр):
/// проверяет реальный платёжный IIN/BIN-префикс (Visa, Mastercard, МИР, Amex, Discover/UnionPay)
/// и контрольную сумму по алгоритму Луна (исключает 13-значные Unix-таймстемпы вроде 1758147215059).
/// </summary>
public static class LuhnValidator
{
    public static bool IsValid(ReadOnlySpan<char> candidate)
    {
        Span<byte> digits = stackalloc byte[20];
        int count = 0;

        for (int i = 0; i < candidate.Length; i++)
        {
            char c = candidate[i];
            if (char.IsAsciiDigit(c))
            {
                if (count >= 19)
                    return false;
                digits[count++] = (byte)(c - '0');
            }
            else if (c is ' ' or '-')
            {
                continue;
            }
            else
            {
                return false;
            }
        }

        if (count is < 15 or > 19)
            return false;

        if (!MatchesKnownPaymentCardBin(digits[..count]))
            return false;

        // Исключаем последовательности из одинаковых цифр
        bool allSame = true;
        for (int i = 1; i < count; i++)
        {
            if (digits[i] != digits[0])
            {
                allSame = false;
                break;
            }
        }

        if (allSame)
            return false;

        int sum = 0;
        bool alternate = false;
        for (int i = count - 1; i >= 0; i--)
        {
            int n = digits[i];
            if (alternate)
            {
                n *= 2;
                if (n > 9)
                    n -= 9;
            }

            sum += n;
            alternate = !alternate;
        }

        return sum > 0 && (sum % 10 == 0);
    }

    /// <summary>
    /// Проверка реальных платёжных IIN/BIN-диапазонов и соответствующих им длин карт:
    /// - Visa: ^4\d{15}$ (строго 16 цифр)
    /// - Mastercard: ^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$ (строго 16 цифр)
    /// - МИР: ^220[0-4]\d{12}$ (16 цифр)
    /// - Amex: ^3[47]\d{13}$ (15 цифр)
    /// - Discover / UnionPay: ^(6011|65|62)\d{12,17}$ (итоговая длина 15..19 цифр)
    /// </summary>
    private static bool MatchesKnownPaymentCardBin(ReadOnlySpan<byte> d)
    {
        int len = d.Length;
        int first2 = (d[0] * 10) + d[1];
        int first4 = (first2 * 100) + (d[2] * 10) + d[3];

        // Visa: строго 16 цифр на 4
        if (d[0] == 4)
            return len == 16;

        // Amex: строго 15 цифр на 34 или 37
        if (first2 is 34 or 37)
            return len == 15;

        // Mastercard: строго 16 цифр на 51..55 или 2221..2720
        if (len == 16 && (first2 is >= 51 and <= 55 || first4 is >= 2221 and <= 2720))
            return true;

        // МИР: 16 цифр на 2200..2204
        if (len == 16 && first4 is >= 2200 and <= 2204)
            return true;

        // Discover / UnionPay: 6011 (+ 12..15 цифр -> 16..19) или 65 / 62 (+ 13..17 цифр -> 15..19)
        if (first4 == 6011 && len is >= 16 and <= 19)
            return true;

        if (first2 is 62 or 65 && len is >= 15 and <= 19)
            return true;

        return false;
    }
}