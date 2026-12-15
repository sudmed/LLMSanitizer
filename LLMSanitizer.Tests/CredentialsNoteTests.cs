using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Xunit;

namespace LLMSanitizer.Tests;

/// <summary>
/// Тесты санитизации заметок с учётными данными:
/// - русские и многословные метки (Логин, Пароль, Пароль ЭЦП, Ключ активации..., Владелец, Сертификат);
/// - связки email:пароль и логин:пароль;
/// - отдельно стоящие сложные случайные пароли со спецсимволами и hex-отпечатки сертификатов;
/// - MAC-адреса формата Cisco (00ab.cdef.1122);
/// - сохранение нечувствительных полей (Teleport Version: 18.11.8, Действителен: с 3 ноября 2026 по 3 ноября 2028).
/// </summary>
public sealed class CredentialsNoteTests
{
    private const string FictionalCredentialsNote = """
        Teleport Version: 18.11.8
        Действителен: с 3 ноября 2026 по 3 ноября 2028

        Учётные связки:
        petrov_av@corp-demo.us:R5.rZ8X>6R5x4
        petrov:Tjm$PEcgK32A2o#tnYU-X!!!
        petrov:Jx8RD0iv0AweWFKgl0Xt

        Резервный мастер-код:
        we32K!q6XjK{XgLP{Bp

        Данные ЭЦП и оборудования:
        Владелец: Петров Алексей Викторович
        Логин: sidorov_adm
        Пароль: Gop9$Lm2#Qv8!Wz
        Пароль ЭЦП: Ecp#9182_SignPass!
        Ключ активации мобильного приложения: KM92-Q81Z-7741-B4XN
        Сертификат: 9B A3 5D F9 D8 80 46 70 9F 8B 9A 60 D3 A2 0B 02
        Отдельный отпечаток: A1 B2 C3 D4 E5 F6 07 18 29 3A 4B 5C
        Коммутатор Cisco MAC: 00ab.cdef.1122
        """;

    [Fact]
    public void CredentialsNote_MasksAllRussianFieldsCredentialPairsComplexPasswordsThumbprintsAndCiscoMac()
    {
        var pipeline = new SanitizationPipeline();
        SanitizeResult result = pipeline.Sanitize(FictionalCredentialsNote, new SanitizeOptions());
        string output = result.SanitizedText;

        // 1. Анти-шум: версия ПО и срок действия сертификата НЕ затронуты
        Assert.Contains("Teleport Version: 18.11.8", output);
        Assert.Contains("Действителен: с 3 ноября 2026 по 3 ноября 2028", output);

        // 2. Связки email:pass и login:pass полностью замаскированы
        Assert.DoesNotContain("petrov_av@corp-demo.us", output);
        Assert.DoesNotContain("R5.rZ8X>6R5x4", output);
        Assert.DoesNotContain("Tjm$PEcgK32A2o#tnYU-X!!!", output);
        Assert.DoesNotContain("Jx8RD0iv0AweWFKgl0Xt", output);
        Assert.Contains("<EMAIL_1>:<PASSWORD_", output);
        Assert.Contains("<USER_1>:<PASSWORD_", output);

        // 3. Отдельно стоящий сложный случайный пароль со спецсимволами скрыт
        Assert.DoesNotContain("we32K!q6XjK{XgLP{Bp", output);

        // 4. Русские и многословные поля скрыты с сохранением названий меток
        Assert.DoesNotContain("Петров Алексей Викторович", output);
        Assert.DoesNotContain("sidorov_adm", output);
        Assert.DoesNotContain("Gop9$Lm2#Qv8!Wz", output);
        Assert.DoesNotContain("Ecp#9182_SignPass!", output);
        Assert.DoesNotContain("KM92-Q81Z-7741-B4XN", output);
        Assert.DoesNotContain("9B A3 5D F9 D8 80 46 70 9F 8B 9A 60 D3 A2 0B 02", output);
        Assert.DoesNotContain("A1 B2 C3 D4 E5 F6 07 18 29 3A 4B 5C", output);

        Assert.Contains("Владелец: <USER_", output);
        Assert.Contains("Логин: <USER_", output);
        Assert.Contains("Пароль: <PASSWORD_", output);
        Assert.Contains("Пароль ЭЦП: <PASSWORD_", output);
        Assert.Contains("Ключ активации мобильного приложения: <TOKEN_", output);
        Assert.Contains("Сертификат: <TOKEN_", output);

        // 5. MAC-адрес формата Cisco скрыт
        Assert.DoesNotContain("00ab.cdef.1122", output);
        Assert.Contains("Коммутатор Cisco MAC: <MAC_1>", output);

        // 6. Полная обратимость через DeSanitizer
        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(FictionalCredentialsNote, restored);
    }

    [Fact]
    public void CredentialsNote_ValidSyntaxMode_RoundTripsCleanly()
    {
        var pipeline = new SanitizationPipeline();
        var options = new SanitizeOptions
        {
            ReplacementStyle = ReplacementStyle.ValidSyntax
        };

        SanitizeResult result = pipeline.Sanitize(FictionalCredentialsNote, options);
        string output = result.SanitizedText;

        Assert.Contains("Teleport Version: 18.11.8", output);
        Assert.Contains("Действителен: с 3 ноября 2026 по 3 ноября 2028", output);
        Assert.Contains("Коммутатор Cisco MAC: 02:00:00:00:00:01", output);
        Assert.DoesNotContain("we32K!q6XjK{XgLP{Bp", output);
        Assert.DoesNotContain("R5.rZ8X>6R5x4", output);

        string restored = DeSanitizer.Restore(output, pipeline.Vault);
        Assert.Equal(FictionalCredentialsNote, restored);
    }
}