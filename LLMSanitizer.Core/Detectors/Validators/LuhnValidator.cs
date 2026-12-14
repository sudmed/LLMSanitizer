namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Валидатор номеров банковских карт (13–19 цифр) по алгоритму Луна.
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

        if (count is < 13 or > 19)
            return false;

        // Исключаем последовательности из одинаковых цифр (например, 0000000000000000)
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
}