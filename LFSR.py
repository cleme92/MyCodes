
import numpy as np
import itertools
import zlib
from pathlib import Path

# --------------------------------------------------
# 1. LOAD ENCRYPTED FILE FROM WINDOWS DOWNLOADS
# --------------------------------------------------

DOWNLOADS = Path.home() / "Downloads"
INPUT_FILE = DOWNLOADS / "flag.enc"
OUTPUT_FILE = DOWNLOADS / "flag.png"

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"Encrypted file not found: {INPUT_FILE}\n"
        "Please check that flag.enc is in your Downloads folder."
    )

ct = INPUT_FILE.read_bytes()

print("Encrypted file loaded successfully!")
print("File size:", len(ct), "bytes")

# --------------------------------------------------
# 2. KNOWN PNG HEADER
# --------------------------------------------------

PNG_HEAD = bytes([
    0x89, 0x50, 0x4E, 0x47,
    0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D,
    0x49, 0x48, 0x44, 0x52
])

N = len(PNG_HEAD)

if len(ct) < 33:
    raise ValueError("Encrypted file is too small to contain a PNG header.")

K = [c ^ p for c, p in zip(ct[:N], PNG_HEAD)]

print("Known keystream:", bytes(K).hex())

# --------------------------------------------------
# 3. LFSR CONFIGURATION
# --------------------------------------------------

L1, L2 = 12, 19

TAP_SCHEMES = {
    'LSB 0-indexed': ({2, 7}, {5, 11}),
    'LSB 1-indexed': ({1, 6}, {4, 10}),
    'MSB 0-indexed': (
        {L1-1-2, L1-1-7},
        {L2-1-5, L2-1-11}
    ),
    'MSB 1-indexed': (
        {L1-2, L1-7},
        {L2-5, L2-11}
    ),
}

# --------------------------------------------------
# 4. GENERATE LFSR OUTPUT BYTES
# --------------------------------------------------

def gen_bytes(states, taps, L, nbytes, order):

    s = states.astype(np.uint64)
    nbits = nbytes * 8

    bits = np.zeros(
        (nbits, len(s)),
        dtype=np.uint8
    )

    for i in range(nbits):

        bits[i] = (s & np.uint64(1)).astype(np.uint8)

        fb = np.zeros(len(s), dtype=np.uint64)

        for t in taps:
            fb ^= (s >> np.uint64(t)) & np.uint64(1)

        s = (
            (s >> np.uint64(1))
            | (fb << np.uint64(L - 1))
        )

    bits = bits.reshape(nbytes, 8, len(s))

    if order == 'msb':
        w = np.array(
            [1 << (7-k) for k in range(8)],
            dtype=np.uint8
        )
    else:
        w = np.array(
            [1 << k for k in range(8)],
            dtype=np.uint8
        )

    return (
        bits * w[None, :, None]
    ).sum(axis=1, dtype=np.uint16).astype(np.uint8)


# --------------------------------------------------
# 5. BUILD LOOKUP TABLE
# --------------------------------------------------

def build_opts(m):

    o = [[[] for _ in range(256)] for _ in range(256)]

    for a in range(256):
        for b in range(256):
            o[a][(a + b) % m].append(b)

    return o


# --------------------------------------------------
# 6. SEARCH FOR LFSR INITIAL STATES
# --------------------------------------------------

def solve(tap1, tap2, order, mod):

    print(
        f"\nSearching: order={order}, modulo={mod}",
        flush=True
    )

    s1 = np.arange(1, 1 << L1, dtype=np.uint64)
    s2 = np.arange(1, 1 << L2, dtype=np.uint64)

    A = gen_bytes(s1, tap1, L1, N, order)
    B = gen_bytes(s2, tap2, L2, N, order)

    Bt = np.ascontiguousarray(B.T)

    table = {
        Bt[j].tobytes(): j
        for j in range(Bt.shape[0])
    }

    opts = build_opts(mod)

    for i in range(A.shape[1]):

        if i % 500 == 0:
            print(
                f"Register 1 progress: {i}/{A.shape[1]}",
                flush=True
            )

        a = A[:, i]

        lists = [
            opts[int(a[n])][K[n]]
            for n in range(N)
        ]

        if any(len(x) == 0 for x in lists):
            continue

        for combo in itertools.product(*lists):

            key = bytes(combo)

            if key in table:
                return (
                    int(s1[i]),
                    int(s2[table[key]])
                )

    return None


# --------------------------------------------------
# 7. REGENERATE KEYSTREAM
# --------------------------------------------------

def keystream(s1v, s2v, tap1, tap2, order, mod, n):

    a = gen_bytes(
        np.array([s1v], dtype=np.uint64),
        tap1, L1, n, order
    )[:, 0].astype(int)

    b = gen_bytes(
        np.array([s2v], dtype=np.uint64),
        tap2, L2, n, order
    )[:, 0].astype(int)

    return bytes(((a + b) % mod).astype(np.uint8))


# --------------------------------------------------
# 8. VALIDATE DECRYPTED PNG
# --------------------------------------------------

def valid_png(data):

    if data[:8] != PNG_HEAD[:8]:
        return False

    ln = int.from_bytes(data[8:12], 'big')

    if data[12:16] != b'IHDR' or ln != 13:
        return False

    return (
        zlib.crc32(data[12:29])
        == int.from_bytes(data[29:33], 'big')
    )


# --------------------------------------------------
# 9. TEST ALL CONVENTIONS
# --------------------------------------------------

found = None

for name, (t1, t2) in TAP_SCHEMES.items():

    for order in ('msb', 'lsb'):

        for mod in (256, 255):

            print("\n" + "=" * 55)
            print("Testing:", name, order, mod)

            res = solve(t1, t2, order, mod)

            tag = f"{name} | byte={order} | mod={mod}"

            if res is None:
                print("No match:", tag, flush=True)
                continue

            s1v, s2v = res

            ks = keystream(
                s1v, s2v,
                t1, t2,
                order, mod,
                len(ct)
            )

            pt = bytes(
                c ^ k for c, k in zip(ct, ks)
            )

            ok = valid_png(pt)

            print(
                f"MATCH: {tag} "
                f"s1={s1v:012b} "
                f"s2={s2v:019b} "
                f"valid_png={ok}",
                flush=True
            )

            if ok:

                found = (
                    name, t1, t2,
                    order, mod,
                    s1v, s2v, pt
                )

                break

        if found:
            break

    if found:
        break


# --------------------------------------------------
# 10. SAVE RECOVERED PNG
# --------------------------------------------------

if found:

    (
        name, t1, t2,
        order, mod,
        s1v, s2v, pt
    ) = found

    OUTPUT_FILE.write_bytes(pt)

    print("\n" + "=" * 55)
    print("SUCCESS! PNG DECRYPTED")
    print("=" * 55)

    print("Working convention:", name)
    print("Byte order:", order)
    print("Modulo:", mod)

    print(
        "Register 1 start state:",
        format(s1v, '012b'),
        "=", s1v
    )

    print(
        "Register 2 start state:",
        format(s2v, '019b'),
        "=", s2v
    )

    print("Decrypted size:", len(pt), "bytes")
    print("PNG CRC validation: PASSED")
    print("Output saved:", OUTPUT_FILE)

else:

    print("\nNo convention produced a valid PNG.")
