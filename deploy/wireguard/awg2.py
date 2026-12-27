"""Public AmneziaWG 2.0 settings shared by the hub and router export."""
from hashlib import sha256

TRANSPORT = "amneziawg-2.0"


def profile(public_key):
    # Stable across restarts and LAN slots. These values are public, not keys.
    seed = sha256((TRANSPORT + ":" + public_key).encode("ascii")).digest()
    values = {"Jc": 4, "Jmin": 40, "Jmax": 80,
              "S1": 32 + seed[0] % 32, "S2": 24 + seed[1] % 24,
              "S3": 8 + seed[2] % 16, "S4": 4 + seed[3] % 8}
    # Separate positive 31-bit bands. Ranges distinguish AWG 2 from 1.x.
    for i in range(1, 5):
        start = i * 400_000_000 + int.from_bytes(seed[4*i:4*i+4], "big") % 390_000_000
        values[f"H{i}"] = f"{start}-{start + 999_999}"
    return "".join(f"{name} = {value}\n" for name, value in values.items())
