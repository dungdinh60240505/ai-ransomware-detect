"""Feature extractor - trích xuất đặc trưng từ file để phân tích."""
import math
import struct
import os
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict


@dataclass
class ExtractedFeatures:
    """Tập hợp tất cả features trích xuất từ file."""
    # ── Entropy ──────────────────────────────────────────
    shannon_entropy: float          # Shannon entropy (0-8)
    block_entropy_mean: float       # Entropy trung bình theo blocks
    block_entropy_std: float        # Độ lệch chuẩn entropy
    high_entropy_ratio: float       # Tỉ lệ block có entropy > 7.0
    max_block_entropy: float        # Entropy cao nhất trong các block

    # ── Byte frequency ────────────────────────────────────
    chi_square_score: float        # Chi-square test vs uniform distribution
    byte_uniformity: float         # Mức độ đều của byte distribution
    most_common_byte_ratio: float  # Tỉ lệ byte phổ biến nhất

    # ── N-gram patterns ──────────────────────────────────
    bigram_entropy: float          # Entropy của bigrams (2-byte pairs)
    trigram_entropy: float         # Entropy của trigrams (3-byte triplets)
    ngram_repetition_ratio: float  # Tỉ lệ n-gram lặp lại

    # ── File structure ────────────────────────────────────
    file_size: int                 # Kích thước file (bytes)
    zero_byte_ratio: float         # Tỉ lệ byte 0x00
    printable_ratio: float         # Tỉ lệ printable ASCII characters
    null_run_max_length: int       # Độ dài chuỗi null bytes dài nhất
    struct_score: float            # Điểm cấu trúc (PE/XML/ZIP... detection)

    # ── Encryption indicators ─────────────────────────────
    cipher_block_size: int         # Ước lượng kích thước cipher block
    cipher_pattern_score: float    # Điểm pattern mã hoá
    entropy_pyramid_score: float   # Entropy distribution pattern

    # ── Locky-specific indicators ──────────────────────────
    locky_extension_match: bool    # Extension có phải Locky variant?
    locky_string_score: float      # Điểm chứa strings đặc trưng Locky
    encrypted_marker_score: float  # Điểm marker mã hoá

    # ── Raw byte stats ────────────────────────────────────
    entropy_histogram: List[float] # Entropy histogram (10 bins)
    byte_skewness: float           # Độ lệch phân bố byte
    byte_kurtosis: float           # Độ nhọn phân bố byte


class FeatureExtractor:
    """
    Trích xuất đặc trưng từ file để phục vụ ML model và signature analysis.
    Thiết kế cho file tối đa 50MB.
    """

    BLOCK_SIZE = 256       # bytes per block for block entropy
    NGRAM_SAMPLE = 4096    # bytes used for n-gram analysis

    def __init__(self):
        self._entropy_hist_cache = []

    # ─────────────────────────────────────────────────────
    #  Main entry point
    # ─────────────────────────────────────────────────────
    def extract(self, file_path: str) -> ExtractedFeatures:
        """Trích xuất toàn bộ features từ file."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        file_size = os.path.getsize(file_path)
        if file_size == 0:
            raise ValueError("File is empty")

        with open(file_path, "rb") as f:
            raw = f.read()

        return self._compute_features(raw, file_size)

    def extract_from_bytes(self, data: bytes) -> ExtractedFeatures:
        """Trích xuất features từ raw bytes (dùng khi upload trực tiếp)."""
        file_size = len(data)
        if file_size == 0:
            raise ValueError("Data is empty")
        return self._compute_features(data, file_size)

    # ─────────────────────────────────────────────────────
    #  Entropy computation
    # ─────────────────────────────────────────────────────
    def _shannon_entropy(self, data: bytes) -> float:
        """Tính Shannon entropy của toàn bộ data."""
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        total = len(data)
        entropy = 0.0
        for count in freq:
            if count == 0:
                continue
            p = count / total
            entropy -= p * math.log2(p)
        return entropy

    def _block_entropy(self, data: bytes) -> Tuple[float, float, float, float]:
        """
        Tính entropy theo blocks.
        Returns: (mean, std, high_ratio, max_entropy)
        """
        block_size = self.BLOCK_SIZE
        n_blocks = len(data) // block_size
        if n_blocks == 0:
            entropy = self._shannon_entropy(data)
            return entropy, 0.0, 1.0 if entropy > 7.0 else 0.0, entropy

        block_entropies = []
        for i in range(n_blocks):
            block = data[i * block_size:(i + 1) * block_size]
            block_entropies.append(self._shannon_entropy(block))

        mean = sum(block_entropies) / len(block_entropies)
        variance = sum((e - mean) ** 2 for e in block_entropies) / len(block_entropies)
        std = math.sqrt(variance)
        high_count = sum(1 for e in block_entropies if e > 7.0)
        high_ratio = high_count / len(block_entropies)
        max_entropy = max(block_entropies)

        return mean, std, high_ratio, max_entropy

    # ─────────────────────────────────────────────────────
    #  Byte frequency analysis
    # ─────────────────────────────────────────────────────
    def _byte_frequency(self, data: bytes) -> Tuple[List[float], float, float, float]:
        """
        Phân tích tần suất byte.
        Returns: (freq_array[256], chi_square, uniformity, most_common_ratio)
        """
        freq = [0] * 256
        for b in data:
            freq[b] += 1

        total = len(data)
        freqs = [f / total for f in freq]

        # Chi-square test vs uniform distribution
        expected = 1.0 / 256.0
        chi_sq = sum((f - expected) ** 2 / expected for f in freqs)

        # Uniformity: how close to uniform
        uniformity = 1.0 - (max(freqs) - min([f for f in freqs if f > 0])) if any(f > 0 for f in freqs) else 0.0

        # Most common byte ratio
        most_common = max(freq) / total if max(freq) > 0 else 0.0

        return freqs, chi_sq, uniformity, most_common

    def _byte_moments(self, data: bytes) -> Tuple[float, float]:
        """
        Tính skewness và kurtosis của phân bố byte.
        """
        if len(data) < 2:
            return 0.0, 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        total = len(data)
        mean = sum(i * freq[i] for i in range(256)) / total
        variance = sum(((i - mean) ** 2) * freq[i] for i in range(256)) / total
        if variance < 1e-10:
            return 0.0, 0.0
        std = math.sqrt(variance)
        skewness = sum(((i - mean) ** 3) * freq[i] for i in range(256)) / (total * std ** 3)
        kurtosis = sum(((i - mean) ** 4) * freq[i] for i in range(256)) / (total * variance ** 2)
        return skewness, kurtosis - 3.0  # excess kurtosis

    # ─────────────────────────────────────────────────────
    #  N-gram analysis
    # ─────────────────────────────────────────────────────
    def _ngram_entropy(self, data: bytes, n: int) -> float:
        """Tính entropy của n-grams."""
        if len(data) < n:
            return 0.0
        counts = {}
        n_vals = []
        step = max(1, len(data) // self.NGRAM_SAMPLE)
        for i in range(0, len(data) - n + 1, step):
            ngram = data[i:i + n]
            counts[ngram] = counts.get(ngram, 0) + 1

        if not counts:
            return 0.0
        total = sum(counts.values())
        entropy = 0.0
        for c in counts.values():
            p = c / total
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    def _ngram_repetition(self, data: bytes) -> float:
        """
        Đo tỉ lệ n-gram lặp lại.
        Encrypted data có xu hướng ít repetition hơn structured data.
        """
        if len(data) < 4:
            return 0.0
        # Use 4-byte ngrams
        ngrams = {}
        step = max(1, len(data) // 8192)
        total = 0
        for i in range(0, len(data) - 3, step):
            ngram = data[i:i + 4]
            ngrams[ngram] = ngrams.get(ngram, 0) + 1
            total += 1

        if total == 0:
            return 0.0
        # Count how many ngrams appear only once
        unique = sum(1 for v in ngrams.values() if v == 1)
        return unique / len(ngrams) if ngrams else 0.0

    # ─────────────────────────────────────────────────────
    #  File structure analysis
    # ─────────────────────────────────────────────────────
    def _analyze_structure(self, data: bytes) -> float:
        """
        Phát hiện file có giữ nguyên cấu trúc không.
        Returns: 0.0 = hoàn toàn random (encrypted), 1.0 = có cấu trúc rõ ràng.
        """
        if len(data) < 512:
            return 0.0

        score = 0.0

        # 1. PE header detection (Windows executables)
        if data[:2] == b"MZ":
            score += 0.3
            if data[60:64] == b"\x50\x45\x00\x00":  # PE signature
                score += 0.3

        # 2. ZIP-based formats (docx, xlsx, zip...)
        if data[:4] == b"PK\x03\x04":
            score += 0.4
            # Check for central directory
            if b"PK\x01\x02" in data[-1024:]:
                score += 0.2

        # 3. JPEG
        if data[:2] == b"\xff\xd8":
            score += 0.5
            if data[-2:] == b"\xff\xd9":
                score += 0.3

        # 4. PNG
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            score += 0.5

        # 5. PDF
        if data[:5] == b"%PDF-":
            score += 0.5

        # 6. XML-based
        if b"<?xml" in data[:512] or b"<html" in data[:512].lower():
            score += 0.3

        # 7. Text-like structure
        printable = sum(1 for b in data[:2048] if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / 2048 > 0.7:
            score += 0.2

        # 8. Header magic bytes
        magic_patterns = [
            (b"GIF", 0.3),
            (b"\x89PNG", 0.4),
            (b"\x1f\x8b", 0.2),  # gzip
            (b"BZh", 0.2),        # bzip2
            (b"RIFF", 0.3),       # AVI/WAV
            (b"\xca\xfe\xba\xbe", 0.3),  # Mach-O
        ]
        for magic, bonus in magic_patterns:
            if data[:len(magic)] == magic:
                score += bonus

        return min(score, 1.0)

    # ─────────────────────────────────────────────────────
    #  Cipher detection
    # ─────────────────────────────────────────────────────
    def _detect_cipher_pattern(self, data: bytes) -> Tuple[int, float]:
        """
        Ước lượng cipher block size và pattern score.
        Returns: (estimated_block_size, pattern_score)
        """
        if len(data) < 512:
            return 16, 0.0

        # Check for common block sizes: 8 (DES), 16 (AES), 32 (AES-256)
        sample = data[:8192]
        block_candidates = [8, 16, 32, 64]

        best_size = 16
        best_score = 0.0

        for block_size in block_candidates:
            # Check if bytes within a block are more similar than across blocks
            # (encrypted data: high intra-block similarity = possible cipher)
            n_blocks = len(sample) // block_size
            if n_blocks < 2:
                continue

            intra_similarity = 0.0
            for bi in range(min(n_blocks, 64)):
                block = sample[bi * block_size:(bi + 1) * block_size]
                if len(block) < 2:
                    continue
                # Average absolute difference within block
                diff = sum(abs(int(block[i]) - int(block[i + 1]))
                           for i in range(len(block) - 1))
                intra_similarity += diff / (len(block) - 1)

            intra_similarity /= min(n_blocks, 64)
            # High difference = encrypted-like (bytes are random)

            # Score this block size
            score = 1.0 - (intra_similarity / 255.0)
            if score > best_score:
                best_score = score
                best_size = block_size

        return best_size, best_score

    def _entropy_pyramid(self, data: bytes) -> float:
        """
        Phân tích phân bố entropy trong file.
        Encrypted file thường có entropy đều cao toàn bộ.
        """
        if len(data) < 512:
            return 0.0

        # Divide file into 10 segments
        n_segs = 10
        seg_size = len(data) // n_segs
        seg_entropies = []
        for i in range(n_segs):
            seg = data[i * seg_size:(i + 1) * seg_size]
            seg_entropies.append(self._shannon_entropy(seg))

        # Encrypted: all segments have high entropy
        all_high = all(e > 6.5 for e in seg_entropies)
        # Structured: some segments low entropy (headers, metadata)
        has_low = any(e < 5.0 for e in seg_entropies)

        if all_high:
            return 1.0  # Fully encrypted-like
        elif has_low:
            return 0.0  # Structured file
        else:
            # Mixed - partial encryption or weird format
            return sum(seg_entropies) / (10 * 8.0)

    # ─────────────────────────────────────────────────────
    #  Locky-specific analysis
    # ─────────────────────────────────────────────────────
    def _locky_string_score(self, data: bytes) -> float:
        """Tìm strings đặc trưng của Locky trong file."""
        score = 0.0
        try:
            text = data.decode("latin-1", errors="ignore")
        except Exception:
            return 0.0

        # Strong indicators
        strong_patterns = [
            "LOCKY", "The_Locky", "decrypt_service@india.com",
            "_odin_file_", "_thor_file_", "_zepto_file_",
            "_osiris_file_", "_ermaid_file_", "_ermaid0",
            "HELP_DECRYPT", "HELP_ODIN", "HELP_THOR",
            "HELP_ZEPTO", "HELP_OSIRIS", "HELP_ERMAID",
            "odin_help@india.com", "thor_help@india.com",
            "osiris@tutanota.com", "ermaid@tuta.io",
            "Payment instruction", "Your files are encrypted",
            "bitcoin", "Bitcoin", "Bitcoin_address",
        ]
        for pattern in strong_patterns:
            if pattern in text:
                score += 0.15

        # Moderate indicators
        moderate_patterns = [
            ".locky", ".odin", ".thor", ".zepto",
            ".osiris", ".ermaid",
            "RSA", "AES", "encrypt",
            "ransomware", "decrypt",
        ]
        for pattern in moderate_patterns:
            if pattern in text:
                score += 0.05

        return min(score, 1.0)

    def _encrypted_marker_score(self, data: bytes) -> float:
        """
        Phát hiện markers mà ransomware thường để lại.
        """
        score = 0.0
        try:
            text = data.decode("latin-1", errors="ignore")
        except Exception:
            return 0.0

        markers = [
            "YOUR FILES HAVE BEEN ENCRYPTED",
            "FILES ENCRYPTED",
            "PAY TO DECRYPT",
            "DECRYPT INSTRUCTIONS",
            "RANSOMWARE",
            "ENCRYPTED BY",
            "RESTORE FILES",
            "BITCOIN",
            "BTC ADDRESS",
            "PAYMENT",
            "DECRYPTION KEY",
            "感染",
            "解密",
            "勒索",
            "encrypted",
            "bitcoins",
            "cryptolocker",
        ]

        for marker in markers:
            if marker.lower() in text.lower():
                score += 0.08

        return min(score, 1.0)

    # ─────────────────────────────────────────────────────
    #  Assemble all features
    # ─────────────────────────────────────────────────────
    def _compute_features(self, data: bytes, file_size: int) -> ExtractedFeatures:
        """Tổng hợp tất cả features."""

        # --- Entropy ---
        shannon = self._shannon_entropy(data)
        block_mean, block_std, high_ratio, max_entropy = self._block_entropy(data)

        # --- Byte frequency ---
        freqs, chi_sq, uniformity, most_common_ratio = self._byte_frequency(data)

        # --- N-gram ---
        bigram_ent = self._ngram_entropy(data, 2)
        trigram_ent = self._ngram_entropy(data, 3)
        ngram_rep = self._ngram_repetition(data)

        # --- File structure ---
        struct_score = self._analyze_structure(data)

        # --- Cipher detection ---
        cipher_block, cipher_score = self._detect_cipher_pattern(data)

        # --- Entropy pyramid ---
        entropy_pyramid = self._entropy_pyramid(data)

        # --- Byte stats ---
        skew, kurtosis = self._byte_moments(data)

        # --- Zero byte ratio ---
        zero_count = data.count(b"\x00")
        zero_ratio = zero_count / len(data)

        # --- Printable ratio ---
        printable = sum(1 for b in data[:4096] if 32 <= b <= 126 or b in (9, 10, 13))
        printable_ratio = printable / min(4096, len(data))

        # --- Null run ---
        max_null_run = 0
        current_run = 0
        for b in data:
            if b == 0:
                current_run += 1
                max_null_run = max(max_null_run, current_run)
            else:
                current_run = 0

        # --- Entropy histogram (10 bins) ---
        n_bins = 10
        bin_size = len(data) // n_bins
        hist = []
        for i in range(n_bins):
            segment = data[i * bin_size:(i + 1) * bin_size]
            hist.append(self._shannon_entropy(segment))

        # --- Locky specific ---
        locky_score = self._locky_string_score(data)
        marker_score = self._encrypted_marker_score(data)

        return ExtractedFeatures(
            shannon_entropy=round(shannon, 6),
            block_entropy_mean=round(block_mean, 6),
            block_entropy_std=round(block_std, 6),
            high_entropy_ratio=round(high_ratio, 6),
            max_block_entropy=round(max_entropy, 6),
            chi_square_score=round(chi_sq, 6),
            byte_uniformity=round(uniformity, 6),
            most_common_byte_ratio=round(most_common_ratio, 6),
            bigram_entropy=round(bigram_ent, 6),
            trigram_entropy=round(trigram_ent, 6),
            ngram_repetition_ratio=round(ngram_rep, 6),
            file_size=file_size,
            zero_byte_ratio=round(zero_ratio, 6),
            printable_ratio=round(printable_ratio, 6),
            null_run_max_length=max_null_run,
            struct_score=round(struct_score, 6),
            cipher_block_size=cipher_block,
            cipher_pattern_score=round(cipher_score, 6),
            entropy_pyramid_score=round(entropy_pyramid, 6),
            locky_extension_match=False,  # Set externally from filename
            locky_string_score=round(locky_score, 6),
            encrypted_marker_score=round(marker_score, 6),
            entropy_histogram=[round(h, 4) for h in hist],
            byte_skewness=round(skew, 6),
            byte_kurtosis=round(kurtosis, 6),
        )

    def to_array(self, features: ExtractedFeatures) -> list:
        """Chuyển features thành numpy array cho ML models."""
        return [
            features.shannon_entropy,
            features.block_entropy_mean,
            features.block_entropy_std,
            features.high_entropy_ratio,
            features.max_block_entropy,
            features.chi_square_score,
            features.byte_uniformity,
            features.most_common_byte_ratio,
            features.bigram_entropy,
            features.trigram_entropy,
            features.ngram_repetition_ratio,
            features.zero_byte_ratio,
            features.printable_ratio,
            features.struct_score,
            features.cipher_block_size / 64.0,  # normalize
            features.cipher_pattern_score,
            features.entropy_pyramid_score,
            features.locky_string_score,
            features.encrypted_marker_score,
            features.byte_skewness,
            features.byte_kurtosis,
        ]
