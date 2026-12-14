using System.IO;
using System.IO.Pipes;
using System.Text;

namespace LLMSanitizer.App.Services;

/// <summary>
/// Контроль единственного экземпляра приложения через Mutex и NamedPipeServerStream.
/// При повторном запуске .exe передаёт сигнал первому экземпляру для поднятия окна из трея.
/// </summary>
public sealed class SingleInstanceService : IDisposable
{
    private const string MutexName = @"Local\LLMSanitizer_SingleInstance_Mutex_v1";
    private const string PipeName = "LLMSanitizer_SingleInstance_Pipe_v1";
    private const string ShowCommand = "SHOW";

    private readonly object _pipeLock = new();
    private Mutex? _mutex;
    private bool _ownsMutex;
    private CancellationTokenSource? _cts;
    private NamedPipeServerStream? _activeServer;
    private bool _disposed;

    public event Action? SecondInstanceLaunched;

    public bool TryAcquireOrSignalExisting()
    {
        _mutex = new Mutex(initiallyOwned: true, MutexName, out bool createdNew);
        _ownsMutex = createdNew;

        if (!createdNew)
        {
            SignalExistingInstance();
            return false;
        }

        _cts = new CancellationTokenSource();
        CancellationToken token = _cts.Token;
        _ = Task.Run(() => ListenPipeLoopAsync(token));
        return true;
    }

    private static void SignalExistingInstance()
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            client.Connect(timeout: 400);
            byte[] payload = Encoding.UTF8.GetBytes(ShowCommand);
            client.Write(payload, 0, payload.Length);
            client.Flush();
        }
        catch
        {
            // Если первый экземпляр занят или завершается — безопасно игнорируем
        }
    }

    private async Task ListenPipeLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(
                    PipeName,
                    PipeDirection.In,
                    maxNumberOfServerInstances: 1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                lock (_pipeLock)
                {
                    if (token.IsCancellationRequested)
                    {
                        server.Dispose();
                        break;
                    }

                    _activeServer = server;
                }

                await server.WaitForConnectionAsync(token).ConfigureAwait(false);

                using var reader = new StreamReader(server, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 128, leaveOpen: true);
                string message = await reader.ReadToEndAsync(token).ConfigureAwait(false);

                if (!token.IsCancellationRequested && message.StartsWith(ShowCommand, StringComparison.Ordinal))
                {
                    SecondInstanceLaunched?.Invoke();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                if (token.IsCancellationRequested)
                    break;
            }
            catch
            {
                if (token.IsCancellationRequested)
                    break;

                try
                {
                    await Task.Delay(150, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            finally
            {
                lock (_pipeLock)
                {
                    if (ReferenceEquals(_activeServer, server))
                        _activeServer = null;
                }

                try
                {
                    server?.Dispose();
                }
                catch
                {
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        if (_cts is not null)
        {
            try
            {
                _cts.Cancel();
            }
            catch
            {
            }
        }

        lock (_pipeLock)
        {
            try
            {
                _activeServer?.Dispose();
            }
            catch
            {
            }

            _activeServer = null;
        }

        if (_cts is not null)
        {
            _cts.Dispose();
            _cts = null;
        }

        if (_mutex is not null)
        {
            if (_ownsMutex)
            {
                try
                {
                    _mutex.ReleaseMutex();
                }
                catch
                {
                }
            }

            _mutex.Dispose();
            _mutex = null;
        }
    }
}