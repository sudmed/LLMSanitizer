namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Валидатор СНИЛС (XXX-XXX-XXX XX) с проверкой контрольного числа по алгоритму ПФР/СФР.
/// </summary>
public static class SnilsValidator
{
    public static bool IsValid(ReadOnlySpan<char> candidate)
    {
        Span<int> d = stackalloc int[11];
        int count = 0;

        for (int i = 0; i < candidate.Length; i++)
        {
            char c = candidate[i];
            if (char.IsAsciiDigit(c))
            {
                if (count >= 11)
                    return false;
                d[count++] = c - '0';
            }
            else if (c is '-' or ' ')
            {
                continue;
            }
            else
            {
                return false;
            }
        }

        if (count != 11)
            return false;

        long baseNumber = 0;
        for (int i = 0; i < 9; i++)
            baseNumber = (baseNumber * 10) + d[i];

        // Контрольное число рассчитывается для номеров больше 001-001-998
        if (baseNumber <= 1001998)
            return false;

        int sum = 0;
        for (int i = 0; i < 9; i++)
            sum += d[i] * (9 - i);

        int expectedCheck;
        if (sum < 100)
        {
            expectedCheck = sum;
        }
        else if (sum is 100 or 101)
        {
            expectedCheck = 0;
        }
        else
        {
            int rem = sum % 101;
            expectedCheck = rem == 100 ? 0 : rem;
        }

        int actualCheck = (d[9] * 10) + d[10];
        return actualCheck == expectedCheck;
    }
}