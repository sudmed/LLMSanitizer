namespace LLMSanitizer.Core.Detectors.Validators;

/// <summary>
/// Валидатор ИНН юридических лиц (10 цифр) и физических лиц/ИП (12 цифр) по алгоритму ФНС РФ.
/// </summary>
public static class InnValidator
{
    private static readonly int[] Weights10 = [2, 4, 10, 3, 5, 9, 4, 6, 8];
    private static readonly int[] Weights12First = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    private static readonly int[] Weights12Second = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];

    public static bool IsValid(ReadOnlySpan<char> candidate)
    {
        if (candidate.Length is not (10 or 12))
            return false;

        Span<int> d = stackalloc int[12];
        for (int i = 0; i < candidate.Length; i++)
        {
            char c = candidate[i];
            if (!char.IsAsciiDigit(c))
                return false;
            d[i] = c - '0';
        }

        // Код региона ФНС не может быть 00
        if (d[0] == 0 && d[1] == 0)
            return false;

        if (candidate.Length == 10)
        {
            int check10 = ComputeChecksum(d, Weights10);
            return d[9] == check10;
        }

        int check11 = ComputeChecksum(d, Weights12First);
        if (d[10] != check11)
            return false;

        int check12 = ComputeChecksum(d, Weights12Second);
        return d[11] == check12;
    }

    private static int ComputeChecksum(ReadOnlySpan<int> digits, int[] weights)
    {
        int sum = 0;
        for (int i = 0; i < weights.Length; i++)
            sum += digits[i] * weights[i];

        return (sum % 11) % 10;
    }
}