"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة المفتاح الجاري (Running Key Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- مشابهة لشفرة فيجنير، لكن المفتاح هو نص طويل (كتاب، مقطع أدبي) بدلاً من كلمة قصيرة.
- المفتاح بنفس طول النص أو أطول منه مما يُصعّب كسرها بالتحليل التكراري (Kasiski Test).
- التشفير:   C_i = (P_i + K_i) mod 26
- فك التشفير: P_i = (C_i - K_i) mod 26
  حيث K_i هو رتبة الحرف رقم i في نص المفتاح الجاري
=============================================================================
"""


def _clean(text: str) -> str:
    """استخراج الأحرف الإنجليزية فقط وتحويلها لكبيرة"""
    return ''.join(c.upper() for c in text if c.isalpha() and c.isascii())


def encrypt(text: str, key_text: str) -> str:
    """
    تشفير النص بشفرة المفتاح الجاري
    ----------------------------------
    C_i = (P_i + K_i) mod 26
    """
    key_clean = _clean(key_text)
    if not key_clean:
        raise ValueError("نص المفتاح الجاري يجب أن يحتوي على أحرف إنجليزية.")

    plain_alpha = _clean(text)
    if len(key_clean) < len(plain_alpha):
        raise ValueError(
            f"نص المفتاح الجاري ({len(key_clean)} حرفاً) أقصر من النص الأصلي "
            f"({len(plain_alpha)} حرفاً). يجب أن يكون المفتاح مساوياً أو أطول."
        )

    result = []
    alpha_idx = 0
    for char in text:
        if char.isalpha() and char.isascii():
            p = ord(char.upper()) - ord('A')
            k = ord(key_clean[alpha_idx]) - ord('A')
            c = (p + k) % 26
            result.append(chr(c + ord('A')) if char.isupper() else chr(c + ord('a')))
            alpha_idx += 1
        else:
            result.append(char)
    return ''.join(result)


def decrypt(text: str, key_text: str) -> str:
    """
    فك تشفير شفرة المفتاح الجاري
    ------------------------------
    P_i = (C_i - K_i) mod 26
    """
    key_clean = _clean(key_text)
    if not key_clean:
        raise ValueError("نص المفتاح الجاري يجب أن يحتوي على أحرف إنجليزية.")

    cipher_alpha = _clean(text)
    if len(key_clean) < len(cipher_alpha):
        raise ValueError(
            f"نص المفتاح الجاري ({len(key_clean)} حرفاً) أقصر من النص المشفر "
            f"({len(cipher_alpha)} حرفاً). يجب أن يكون المفتاح مساوياً أو أطول."
        )

    result = []
    alpha_idx = 0
    for char in text:
        if char.isalpha() and char.isascii():
            c = ord(char.upper()) - ord('A')
            k = ord(key_clean[alpha_idx]) - ord('A')
            p = (c - k) % 26
            result.append(chr(p + ord('A')) if char.isupper() else chr(p + ord('a')))
            alpha_idx += 1
        else:
            result.append(char)
    return ''.join(result)


def get_keystream_preview(text: str, key_text: str) -> list[tuple[str, str]]:
    """
    إرجاع قائمة (حرف النص، حرف المفتاح المقابل) للعرض في الـ Key Stream Tracker
    """
    key_clean = _clean(key_text)
    plain_alpha = _clean(text)
    pairs = []
    for i, p in enumerate(plain_alpha):
        if i < len(key_clean):
            pairs.append((p, key_clean[i]))
        else:
            break
    return pairs


def get_steps(text: str, key_text: str, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية الرياضية"""
    key_clean = _clean(key_text)
    plain_alpha = _clean(text)
    lines = [
        f"{'═' * 60}",
        f"  شفرة المفتاح الجاري (Running Key Cipher) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 60}",
        f"  النص ({len(plain_alpha)} حرفاً):    {plain_alpha[:40]}{'...' if len(plain_alpha)>40 else ''}",
        f"  المفتاح ({len(key_clean)} حرفاً): {key_clean[:40]}{'...' if len(key_clean)>40 else ''}",
        f"{'─' * 60}",
        "  محاذاة النص مع المفتاح:",
    ]
    limit = min(len(plain_alpha), len(key_clean), 20)
    for i in range(limit):
        p_char = plain_alpha[i]
        k_char = key_clean[i]
        pv = ord(p_char) - ord('A')
        kv = ord(k_char) - ord('A')
        if do_decrypt:
            rv = (pv - kv) % 26
            lines.append(f"    C='{p_char}'({pv:2d}) K='{k_char}'({kv:2d}) → ({pv}-{kv}) mod 26 = {rv:2d} → '{chr(rv+ord('A'))}'")
        else:
            rv = (pv + kv) % 26
            lines.append(f"    P='{p_char}'({pv:2d}) K='{k_char}'({kv:2d}) → ({pv}+{kv}) mod 26 = {rv:2d} → '{chr(rv+ord('A'))}'")
    if limit < len(plain_alpha):
        lines.append(f"    ... و {len(plain_alpha)-limit} حرفاً آخر")
    return '\n'.join(lines)
