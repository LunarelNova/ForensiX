import math

def analyze_entropy(file_path):
    signals = {
        "high_entropy": False
    }

    try:
        with open(file_path, "rb") as f:
            data = f.read()

        if not data:
            return signals

        length = len(data)
        byte_freq = {}

        for byte in data:
            byte_freq[byte] = byte_freq.get(byte, 0) + 1

        entropy = 0.0
        for freq in byte_freq.values():
            p = freq / length
            entropy -= p * math.log2(p)

        if entropy > 7.5:
            signals["high_entropy"] = True

    except Exception:
        pass  # silent failure by design

    return signals
