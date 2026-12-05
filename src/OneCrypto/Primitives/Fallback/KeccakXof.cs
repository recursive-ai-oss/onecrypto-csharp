using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace RecursiveAI.OneCrypto.Primitives.Fallback;

/// <summary>The 25 lanes of the Keccak state, held inline so a sponge needs no allocation.</summary>
[InlineArray(25)]
internal struct KeccakState
{
    private ulong _lane;
}

/// <summary>
/// An incremental SHA-3 / SHAKE sponge (FIPS 202 section 4): absorb any number of pieces, then squeeze any number of times. Input is
/// xored straight into the state, so no block buffer is kept. Use it by reference (it is a struct holding the state); call
/// <see cref="Clear"/> when what was absorbed was secret.
/// </summary>
internal struct KeccakXof
{
    private KeccakState _state;
    private readonly int _rate;
    private readonly byte _suffix;
    private int _pos;
    private bool _squeezing;

    /// <summary>Starts a sponge.</summary>
    /// <param name="rate">The rate in bytes, one of the <c>Keccak.Rate*</c> constants (a multiple of 8).</param>
    /// <param name="suffix"><see cref="Keccak.SuffixSha3"/> or <see cref="Keccak.SuffixShake"/>.</param>
    public KeccakXof(int rate, byte suffix)
    {
        _state = default;
        _rate = rate;
        _suffix = suffix;
        _pos = 0;
        _squeezing = false;
    }

    /// <summary>Absorbs more input. Not allowed once squeezing has started.</summary>
    public void Absorb(ReadOnlySpan<byte> data)
    {
        if (_squeezing)
        {
            throw new InvalidOperationException("The sponge is already squeezing.");
        }

        Span<ulong> st = _state;
        while (data.Length > 0)
        {
            if ((_pos & 7) != 0 || data.Length < 8)
            {
                // Bytes up to the next lane boundary, or the short tail.
                int n = Math.Min(Math.Min(data.Length, _rate - _pos), (_pos & 7) != 0 ? 8 - (_pos & 7) : data.Length);
                for (int i = 0; i < n; i++)
                {
                    st[_pos >> 3] ^= (ulong)data[i] << (8 * (_pos & 7));
                    _pos++;
                }

                data = data[n..];
            }
            else
            {
                int lanes = Math.Min((_rate - _pos) >> 3, data.Length >> 3);
                int lane = _pos >> 3;
                for (int i = 0; i < lanes; i++)
                {
                    st[lane + i] ^= BinaryPrimitives.ReadUInt64LittleEndian(data[(8 * i)..]);
                }

                _pos += 8 * lanes;
                data = data[(8 * lanes)..];
            }

            if (_pos == _rate)
            {
                Keccak.Permute(st);
                _pos = 0;
            }
        }
    }

    /// <summary>Squeezes output; successive calls continue the same stream.</summary>
    public void Squeeze(Span<byte> output)
    {
        Span<ulong> st = _state;
        if (!_squeezing)
        {
            // FIPS 202 section B.2: domain bits, then pad10*1.
            st[_pos >> 3] ^= (ulong)_suffix << (8 * (_pos & 7));
            st[(_rate - 1) >> 3] ^= 0x80UL << (8 * ((_rate - 1) & 7));
            Keccak.Permute(st);
            _pos = 0;
            _squeezing = true;
        }

        while (output.Length > 0)
        {
            if (_pos == _rate)
            {
                Keccak.Permute(st);
                _pos = 0;
            }

            if ((_pos & 7) != 0 || output.Length < 8)
            {
                int n = Math.Min(Math.Min(output.Length, _rate - _pos), (_pos & 7) != 0 ? 8 - (_pos & 7) : output.Length);
                for (int i = 0; i < n; i++)
                {
                    output[i] = (byte)(st[_pos >> 3] >> (8 * (_pos & 7)));
                    _pos++;
                }

                output = output[n..];
            }
            else
            {
                int lanes = Math.Min((_rate - _pos) >> 3, output.Length >> 3);
                int lane = _pos >> 3;
                if (BitConverter.IsLittleEndian)
                {
                    // Bulk copy of whole lanes: bounded by the slices (lanes * 8 bytes from lane, both inside their spans), and the
                    // byte order of a little-endian lane in memory is the stream order, so this is a plain copy.
                    MemoryMarshal.AsBytes(st.Slice(lane, lanes)).CopyTo(output);
                }
                else
                {
                    for (int i = 0; i < lanes; i++)
                    {
                        BinaryPrimitives.WriteUInt64LittleEndian(output[(8 * i)..], st[lane + i]);
                    }
                }

                _pos += 8 * lanes;
                output = output[(8 * lanes)..];
            }
        }
    }

    /// <summary>Wipes the state.</summary>
    public void Clear()
    {
        Span<ulong> st = _state;
        st.Clear();
        _pos = 0;
    }
}
