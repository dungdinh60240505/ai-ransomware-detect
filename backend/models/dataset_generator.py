"""
Dataset Generator - Tạo synthetic dataset để huấn luyện ML models.
Bao gồm:
  - Clean file samples (text, binary có cấu trúc)
  - Encrypted samples mô phỏng Locky behavior
  - Labeled dataset cho training
"""
import hashlib
import math
import os
import random
import struct
from functools import partial
from typing import List, Tuple
from dataclasses import dataclass
import numpy as np

from .feature_extractor import FeatureExtractor


@dataclass
class Sample:
    label: str
    variant: str  # locky-classic, locky-odin, clean, other-ransomware
    data: bytes


class DatasetGenerator:
    """
    Tạo synthetic samples để huấn luyện ML models.
    Các sample mô phỏng behavior của:
      - File sạch (clean): entropy thấp, có cấu trúc rõ ràng
      - Locky variants: entropy cao, không cấu trúc
      - Other ransomware: entropy cao nhưng patterns khác
    """

    # Entropy thresholds
    CLEAN_ENTROPY_RANGE = (3.5, 6.5)
    LOCKY_ENTROPY_RANGE = (7.0, 8.0)
    OTHER_Ransom_ENTROPY_RANGE = (6.5, 7.5)
    # Additional ransomware family entropy ranges
    RANSOMWARE_ENTROPY_RANGES = {
        "wannacry":   (7.2, 7.9),
        "conti":      (7.0, 8.0),
        "revil":      (7.1, 7.9),
        "badrabbit":  (6.8, 7.8),
        "ryuk":       (7.0, 7.9),
        "darkside":   (7.1, 8.0),
        "blackcat":   (7.2, 8.0),
        "petya":      (6.5, 7.5),
    }

    def __init__(self, seed: int = 42):
        random.seed(seed)
        np.random.seed(seed)
        self.fe = FeatureExtractor()

    # ─────────────────────────────────────────────────────
    #  Clean file generators
    # ─────────────────────────────────────────────────────
    def _gen_clean_text(self, size: int) -> bytes:
        """Tạo text file có entropy thấp-trung bình."""
        words = [
            b"the", b"be", b"to", b"of", b"and", b"in", b"that", b"have", b"I",
            b"it", b"for", b"not", b"on", b"with", b"he", b"as", b"you", b"do",
            b"at", b"this", b"but", b"his", b"by", b"from", b"they", b"we", b"say",
            b"her", b"she", b"or", b"an", b"will", b"my", b"one", b"all", b"would",
            b"there", b"their", b"what", b"so", b"up", b"out", b"if", b"about",
            b"who", b"get", b"which", b"go", b"me", b"when", b"make", b"can",
            b"like", b"time", b"no", b"just", b"him", b"know", b"take", b"people",
            b"into", b"year", b"your", b"good", b"some", b"could", b"them",
            b"see", b"other", b"than", b"then", b"now", b"look", b"only", b"come",
            b"its", b"over", b"think", b"also", b"back", b"after", b"use", b"two",
            b"how", b"our", b"work", b"first", b"well", b"way", b"even", b"new",
            b"want", b"because", b"any", b"these", b"give", b"day", b"most", b"us",
            b"report", b"data", b"file", b"system", b"network", b"computer",
            b"software", b"hardware", b"information", b"technology", b"internet",
        ]
        content = b""
        while len(content) < size:
            line = b" ".join(random.choices(words, k=random.randint(5, 15)))
            content += line + b"\n"
        return content[:size]

    def _gen_clean_binary_structured(self, size: int, struct_type: str) -> bytes:
        """Tạo binary file có cấu trúc rõ ràng (PE, ZIP, JPEG)."""
        if struct_type == "pe":
            # Minimal PE header
            pe = bytearray(size)
            pe[0:2] = b"MZ"  # DOS header
            pe[0x3C:0x40] = struct.pack("<I", 0x80)  # PE offset
            pe[0x80:0x84] = b"PE\x00\x00"  # PE signature
            pe[0x88:0x8A] = struct.pack("<H", 0x014C)  # Machine: i386
            pe[0x8A:0x8C] = struct.pack("<H", 1)  # Number of sections
            # Fill rest with structured data
            for i in range(0x90, size, 16):
                struct.pack_into("<HHIIIHH", pe, i, 0, 0, 0, 0, 0, 0, 0)
            return bytes(pe)

        elif struct_type == "zip":
            zip_data = bytearray(size)
            zip_data[0:4] = b"PK\x03\x04"  # Local file header
            zip_data[4:6] = struct.pack("<H", 20)  # Version needed
            zip_data[6:8] = struct.pack("<H", 0)  # Flags
            zip_data[8:10] = struct.pack("<H", 0)  # Compression: none
            zip_data[10:12] = struct.pack("<H", 0)  # Mod time
            zip_data[12:14] = struct.pack("<H", 0)  # Mod date
            # Fill with data
            for i in range(30, size - 30, 16):
                zip_data[i:i + 16] = os.urandom(16)
            return bytes(zip_data)

        elif struct_type == "jpeg":
            jpg = bytearray(size)
            jpg[0:2] = b"\xff\xd8"  # SOI
            jpg[2:4] = b"\xff\xe0"  # APP0
            jpg[4:6] = struct.pack(">H", 16)  # Length
            jpg[6:10] = b"JFIF\x00"
            # Fill with structured JPEG data
            pos = 10
            while pos < size - 4:
                marker = random.choice([0xC0, 0xC2, 0xDB, 0xDA, 0xFE])
                seg_len = min(random.randint(10, 256), size - pos - 4)
                jpg[pos:pos + 2] = b"\xff" + bytes([marker])
                jpg[pos + 2:pos + 4] = struct.pack(">H", seg_len)
                jpg[pos + 4:pos + 2 + seg_len] = os.urandom(seg_len - 2)
                pos += 2 + seg_len
            jpg[-2:] = b"\xff\xd9"  # EOI
            return bytes(jpg)

        elif struct_type == "png":
            png = bytearray(size)
            # PNG signature
            sig = b"\x89PNG\r\n\x1a\n"
            for i, b_val in enumerate(sig):
                png[i] = b_val
            # IHDR chunk
            png[8:12] = b"IHDR"
            png[12:16] = struct.pack(">I", 0)  # width
            png[16:20] = struct.pack(">I", 0)  # height
            png[20] = 8   # bit depth
            png[21] = 2   # color type: RGB
            png[22] = 0   # compression
            png[23] = 0   # filter
            png[24] = 0   # interlace
            # Fill with structured data
            for i in range(32, size - 12, 16):
                png[i:i + 16] = os.urandom(16)
            return bytes(png)

        else:
            return os.urandom(size)

    def _gen_clean_db(self, size: int) -> bytes:
        """Tạo database file có pattern lặp."""
        data = bytearray(size)
        record_size = 64
        for i in range(0, size - record_size, record_size):
            struct.pack_into("<I", data, i, i // record_size)
            struct.pack_into("<I", data, i + 4, random.randint(0, 1000))
            for j in range(8, 56):
                data[i + j] = random.choice(b"abcdefghijklmnop")
            data[i + 56:i + 60] = b"EOF;"
        return bytes(data)

    def _gen_clean_compressed(self, size: int) -> bytes:
        """Tạo file nén (gzip-like) — entropy trung bình-cao, dễ nhầm với ransomware."""
        try:
            import zlib
            content = os.urandom(max(1, size // 2))
            compressed = zlib.compress(content, level=random.randint(1, 9))
            result = bytearray(size)
            result[:min(len(compressed), size)] = compressed[:size]
            for i in range(min(len(compressed), size), size):
                result[i] = i % 256
            return bytes(result)
        except Exception:
            return os.urandom(size)

    def _gen_clean_json(self, size: int) -> bytes:
        """Tạo JSON file có cấu trúc — entropy trung bình."""
        import json
        items = []
        while len(bytes(json.dumps(items), "utf-8")) < size:
            items.append({
                "id": random.randint(1, 99999),
                "name": "".join(random.choices("abcdefghijklmnop", k=random.randint(5, 20))),
                "active": random.choice([True, False]),
                "score": round(random.uniform(0, 100), 2),
                "tags": random.sample(["a", "b", "c", "d", "e"], k=random.randint(1, 3)),
            })
        return bytes(json.dumps(items, indent=2), "utf-8")[:size]

    def _gen_clean_xml(self, size: int) -> bytes:
        """Tạo XML file có cấu trúc."""
        content = '<?xml version="1.0" encoding="UTF-8"?>\n<root>\n'
        while len(bytes(content, "utf-8")) < size:
            content += f'  <item id="{random.randint(1,9999)}">\n'
            content += f'    <name>Item_{random.randint(1,999)}</name>\n'
            content += f'    <value>{random.randint(0, 999999)}</value>\n  </item>\n'
        content += '</root>'
        return bytes(content, "utf-8")[:size]

    # ─────────────────────────────────────────────────────
    #  Encrypted file generators (simulating Locky variants)
    # ─────────────────────────────────────────────────────
    def _gen_encrypted_aes_cbc(self, size: int, key_size: int = 256) -> bytes:
        """
        Mô phỏng AES-CBC encrypted data (Locky classic, odin, thor, ermaid).
        Encrypt TEXT thực để output có entropy ~7.9-8.0 (như file bị ransomware mã hoá thực sự).
        """
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(key_size // 8)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            # Encrypt TEXT thực, KHÔNG phải os.urandom()
            plain_text = self._gen_clean_text(size).rstrip(b"\n")
            if len(plain_text) < 16:
                plain_text = plain_text.ljust(16, b" ")
            # Pad to block size
            pad_len = 16 - (len(plain_text) % 16)
            plain_text += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain_text)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_encrypted_aes_gcm(self, size: int, key_size: int = 256) -> bytes:
        """Mô phỏng AES-GCM encrypted data (Locky osiris). Encrypt TEXT thực."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(key_size // 8)
            nonce = get_random_bytes(12)
            cipher = AES.new(key, AES.MODE_GCM, nonce)
            plain_text = self._gen_clean_text(size).rstrip(b"\n")
            plain_text = plain_text.ljust(16, b" ")
            pad_len = 16 - (len(plain_text) % 16)
            plain_text += bytes([pad_len] * pad_len)
            encrypted, tag = cipher.encrypt_and_digest(plain_text)
            return nonce + encrypted + tag
        except Exception:
            return os.urandom(size)

    def _gen_encrypted_aes_cfb(self, size: int, key_size: int = 128) -> bytes:
        """Mô phỏng AES-CFB encrypted data (Locky zepto). Encrypt TEXT thực."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(key_size // 8)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CFB, iv, segment_size=8)
            plain_text = self._gen_clean_text(size).rstrip(b"\n")
            plain_text = plain_text.ljust(16, b" ")
            encrypted = cipher.encrypt(plain_text)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_other_ransomware(self, size: int) -> bytes:
        """Mô phỏng XOR-encrypted ransomware (older variants). Encrypt real text."""
        key = bytes([random.randint(1, 255) for _ in range(16)])
        plain_text = self._gen_clean_text(size)
        result = bytearray(size)
        for i in range(min(len(plain_text), size)):
            result[i] = plain_text[i] ^ key[i % len(key)]
        return bytes(result)

    def _gen_wannacry(self, size: int) -> bytes:
        """Mô phỏng WannaCry - AES-128 encrypted. Encrypt JSON thực."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(16)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_json(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_conti(self, size: int) -> bytes:
        """Mô phỏng Conti - AES-256 encrypted. Encrypt text thực."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(32)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_text(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_revil(self, size: int) -> bytes:
        """Mô phỏng REvil/Sodinokibi - ChaCha20-like. Encrypt real text."""
        try:
            key = bytes(random.randint(1, 255) for _ in range(32))
            nonce = bytes(random.randint(1, 255) for _ in range(12))
            plain_text = self._gen_clean_text(size)
            result = bytearray(len(plain_text))
            for i in range(len(plain_text)):
                result[i] = plain_text[i] ^ key[(i + int.from_bytes(nonce[:4], "little")) % 32]
            return bytes(result)
        except Exception:
            return os.urandom(size)

    def _gen_badrabbit(self, size: int) -> bytes:
        """Mô phỏng BadRabbit - AES-256. Encrypt DB-like content."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(32)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_db(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_ryuk(self, size: int) -> bytes:
        """Mô phỏng Ryuk - AES-256. Encrypt text thực."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(32)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_text(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_darkside(self, size: int) -> bytes:
        """Mô phỏng DarkSide - AES-256. Encrypt XML content."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(32)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_xml(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_blackcat(self, size: int) -> bytes:
        """Mô phỏng BlackCat/ALPHV - AES-256. Encrypt JSON content."""
        try:
            from Crypto.Cipher import AES
            from Crypto.Random import get_random_bytes
            key = get_random_bytes(32)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plain = self._gen_clean_json(size)
            pad_len = 16 - (len(plain) % 16)
            plain += bytes([pad_len] * pad_len)
            encrypted = cipher.encrypt(plain)
            return iv + encrypted
        except Exception:
            return os.urandom(size)

    def _gen_petya(self, size: int) -> bytes:
        """Mô phỏng Petya/NotPetya - Salsa20-like. Encrypt real text."""
        try:
            key = bytes(random.randint(1, 255) for _ in range(32))
            plain_text = self._gen_clean_text(size)
            result = bytearray(len(plain_text))
            for round_num in range(8):
                for i in range(len(plain_text)):
                    idx = (i + round_num * 3) % 32
                    result[i] ^= plain_text[i] ^ key[idx]
            return bytes(result)
        except Exception:
            return os.urandom(size)

    # ─────────────────────────────────────────────────────
    #  Generate full dataset
    # ─────────────────────────────────────────────────────
    def generate(self,
                 n_clean: int = 800,
                 n_per_variant: int = 200,
                 output_dir: str = "dataset") -> Tuple[List[Sample], List[Sample]]:
        """
        Tạo dataset hoàn chỉnh.

        Returns:
            (training_samples, test_samples)
        """
        train_samples: List[Sample] = []
        test_samples: List[Sample] = []

        def add_samples(samples: List[Sample], n: int, label: str, variant: str,
                        gen_fn):
            for _ in range(n):
                # Đa dạng kích thước: 256 bytes → 100KB
                size = random.choice([
                    random.randint(256, 2048),
                    random.randint(2048, 16384),
                    random.randint(16384, 51200),
                ])
                try:
                    data = gen_fn(size)
                    if len(data) >= 256:
                        samples.append(Sample(label=label, variant=variant, data=data))
                except Exception:
                    pass

        # ── Clean files ────────────────────────────────────
        clean_fns = [
            ("text", partial(self._gen_clean_text)),
            ("pe", partial(self._gen_clean_binary_structured, struct_type="pe")),
            ("zip", partial(self._gen_clean_binary_structured, struct_type="zip")),
            ("jpeg", partial(self._gen_clean_binary_structured, struct_type="jpeg")),
            ("png", partial(self._gen_clean_binary_structured, struct_type="png")),
            ("db", partial(self._gen_clean_db)),
            ("json", partial(self._gen_clean_json)),
            ("xml", partial(self._gen_clean_xml)),
            ("compressed", partial(self._gen_clean_compressed)),
        ]

        n_train_clean = int(n_clean * 0.8)
        n_test_clean = n_clean - n_train_clean
        n_train_per_type = n_train_clean // len(clean_fns)
        n_test_per_type = n_test_clean // len(clean_fns)

        for name, fn in clean_fns:
            add_samples(train_samples, n_train_per_type, "clean", "clean", fn)
            add_samples(test_samples, n_test_per_type, "clean", "clean", fn)

        # ── Locky variants ────────────────────────────────
        locky_variants = [
            ("locky-classic", partial(self._gen_encrypted_aes_cbc, key_size=256)),
            ("locky-odin",    partial(self._gen_encrypted_aes_cbc, key_size=256)),
            ("locky-thor",    partial(self._gen_encrypted_aes_cbc, key_size=256)),
            ("locky-zepto",   partial(self._gen_encrypted_aes_cfb, key_size=128)),
            ("locky-osiris",  partial(self._gen_encrypted_aes_gcm, key_size=256)),
            ("locky-ermaid",  partial(self._gen_encrypted_aes_cbc, key_size=256)),
        ]

        for variant_id, enc_fn in locky_variants:
            n_train = int(n_per_variant * 0.8)
            n_test = n_per_variant - n_train
            add_samples(train_samples, n_train, "locky", variant_id, enc_fn)
            add_samples(test_samples, n_test, "locky", variant_id, enc_fn)

        # ── Other ransomware families ───────────────────────
        other_ransomware = [
            ("wannacry",  partial(self._gen_wannacry)),
            ("conti",     partial(self._gen_conti)),
            ("revil",     partial(self._gen_revil)),
            ("badrabbit", partial(self._gen_badrabbit)),
            ("ryuk",      partial(self._gen_ryuk)),
            ("darkside",  partial(self._gen_darkside)),
            ("blackcat",  partial(self._gen_blackcat)),
            ("petya",     partial(self._gen_petya)),
        ]

        for family_id, enc_fn in other_ransomware:
            n_var = n_per_variant // 2
            n_train = int(n_var * 0.8)
            n_test = n_var - n_train
            add_samples(train_samples, n_train, "other-ransomware", family_id, enc_fn)
            add_samples(test_samples, n_test, "other-ransomware", family_id, enc_fn)

        random.shuffle(train_samples)
        random.shuffle(test_samples)

        return train_samples, test_samples

    def save_dataset(self, samples: List[Sample], output_dir: str):
        """Lưu dataset ra file để tái sử dụng."""
        os.makedirs(output_dir, exist_ok=True)
        for i, sample in enumerate(samples):
            subdir = os.path.join(output_dir, sample.variant)
            os.makedirs(subdir, exist_ok=True)
            filepath = os.path.join(subdir, f"sample_{i:06d}.bin")
            with open(filepath, "wb") as f:
                f.write(sample.data)

    def load_dataset(self, dataset_dir: str) -> List[Sample]:
        """Load dataset từ directory."""
        samples = []
        for variant in os.listdir(dataset_dir):
            variant_dir = os.path.join(dataset_dir, variant)
            if not os.path.isdir(variant_dir):
                continue
            label = "locky" if variant.startswith("locky") else "clean" \
                if variant == "clean" else "other-ransomware"
            for fname in os.listdir(variant_dir):
                fpath = os.path.join(variant_dir, fname)
                with open(fpath, "rb") as f:
                    data = f.read()
                samples.append(Sample(label=label, variant=variant, data=data))
        return samples
