using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// A buffer for private key material, which Dispose zeroes. The array is pinned, so the GC never
/// moves it and leaves behind a copy that can't be zeroed. Copies of the struct share the array.
/// </summary>
internal readonly struct SecretBuffer : IDisposable
{
    private readonly byte[] _array;

    public SecretBuffer(int length) => _array = GC.AllocateArray<byte>(length, pinned: true);

    public static SecretBuffer Copy(ReadOnlySpan<byte> source)
    {
        var buffer = new SecretBuffer(source.Length);
        source.CopyTo(buffer.Span);
        return buffer;
    }

    public Span<byte> Span => _array;

    public Memory<byte> Memory => _array;

    public void Dispose() => CryptographicOperations.ZeroMemory(_array);
}
