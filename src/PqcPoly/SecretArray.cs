namespace PqcPoly;

/// <summary>
/// Arrays for private key material. They're pinned, so the GC never moves one and leaves behind a
/// copy that can't be zeroed. Whoever holds one zeroes it with
/// <see cref="System.Security.Cryptography.CryptographicOperations.ZeroMemory"/> when done.
/// </summary>
internal static class SecretArray
{
    public static byte[] Allocate(int length) => GC.AllocateArray<byte>(length, pinned: true);

    public static byte[] Copy(ReadOnlySpan<byte> source)
    {
        byte[] array = Allocate(source.Length);
        source.CopyTo(array);
        return array;
    }
}
