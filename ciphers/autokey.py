"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة المفتاح التلقائي (Auto-Key Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- تطوير لشفرة فيجنير: بعد انتهاء المفتاح الأولي (seed) يُضاف النص الأصلي نفسه
  لتمديد المفتاح تلقائياً (لا يتكرر المفتاح بصورة دورية كما في فيجنير).
- التشفير:   C_i = (P_i + K_i) mod 26
  حيث K_i = مفتاح البذرة ثم أحرف النص الأصلي للأماكن البعيدة عن البذرة
- فك التشفير: P_i = (C_i - K_i) mod 26
  حيث K_i = مفتاح البذرة ثم أحرف النص المُعاد فك تشفيره
=============================================================================
"""


def _clean(text: str) -> str:
    """تنظيف النص وإبقاء الأحرف الإنجليزية فقط بحروف كبيرة"""
    return ''.join(c.upper() for c in text if c.isalpha() and c.isascii())


def _build_keystream_encrypt(plain_alpha: str, seed: str) -> list[int]:
    """
    بناء تيار المفتاح للتشفير:
    البذرة أولاً ثم قيم أحرف النص الأصلي
    """
    seed_vals = [ord(c) - ord('A') for c in seed]
    plain_vals = [ord(c) - ord('A') for c in plain_alpha]
    # المفتاح = seed + plain[0:n-len(seed)]
    key_stream = (seed_vals + plain_vals)[:len(plain_alpha)]
    return key_stream


def _build_keystream_decrypt(cipher_alpha: str, seed: str) -> list[int]:
    """
    بناء تيار المفتاح لفك التشفير:
    نُعيد بناء المفتاح تدريجياً لأن كل P_i يُصبح K_{i+len(seed)}
    """
    seed_vals = [ord(c) - ord('A') for c in seed]
    key_stream = list(seed_vals)
    cipher_vals = [ord(c) - ord('A') for c in cipher_alpha]
    plain_vals = []
    for i, c in enumerate(cipher_vals):
        k = key_stream[i]
        p = (c - k) % 26
        plain_vals.append(p)
        key_stream.append(p)  # النص المُفكك يُضاف للمفتاح
    return key_stream[:len(cipher_alpha)], plain_vals


def encrypt(text: str, seed: str) -> str:
    """
    تشفير النص بشفرة المفتاح التلقائي
    -----------------------------------
    C_i = (P_i + K_i) mod 26
    """
    seed = _clean(seed)
    if not seed:
        raise ValueError("بذرة المفتاح (Seed) يجب أن تحتوي على أحرف إنجليزية.")

    result = []
    alpha_idx = 0  # عداد مواضع الأحرف الأبجدية
    plain_alpha = _clean(text)  # النص الأبجدي النظيف لبناء تيار المفتاح
    key_stream = _build_keystream_encrypt(plain_alpha, seed)

    for char in text:
        if char.isalpha() and char.isascii():
            p = ord(char.upper()) - ord('A')
            k = key_stream[alpha_idx]
            c = (p + k) % 26
            # الإبقاء على حالة الحرف الأصلية
            result.append(chr(c + ord('A')) if char.isupper() else chr(c + ord('a')))
            alpha_idx += 1
        else:
            result.append(char)
    return ''.join(result)


def decrypt(text: str, seed: str) -> str:
    """
    فك تشفير شفرة المفتاح التلقائي
    --------------------------------
    P_i = (C_i - K_i) mod 26
    """
    seed = _clean(seed)
    if not seed:
        raise ValueError("بذرة المفتاح (Seed) يجب أن تحتوي على أحرف إنجليزية.")

    cipher_alpha = _clean(text)
    _, plain_vals = _build_keystream_decrypt(cipher_alpha, seed)

    result = []
    alpha_idx = 0
    for char in text:
        if char.isalpha() and char.isascii():
            p = plain_vals[alpha_idx]
            result.append(chr(p + ord('A')) if char.isupper() else chr(p + ord('a')))
            alpha_idx += 1
        else:
            result.append(char)
    return ''.join(result)


def get_keystream(text: str, seed: str, do_decrypt: bool = False) -> list[tuple[str, str, int]]:
    """
    إرجاع قائمة (حرف النص، حرف المفتاح، الناتج) للعرض في الـ Key Stream Tracker
    """
    seed = _clean(seed)
    plain_alpha = _clean(text)
    if do_decrypt:
        key_stream, plain_vals = _build_keystream_decrypt(plain_alpha, seed)
        result = []
        for i, (c, k, p) in enumerate(zip(plain_alpha, key_stream, plain_vals)):
            result.append((c, chr(k + ord('A')), p))
        return result
    else:
        key_stream = _build_keystream_encrypt(plain_alpha, seed)
        result = []
        for i, (p_char, k) in enumerate(zip(plain_alpha, key_stream)):
            c = (ord(p_char) - ord('A') + k) % 26
            result.append((p_char, chr(k + ord('A')), c))
        return result


def get_steps(text: str, seed: str, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية الرياضية"""
    seed_clean = _clean(seed)
    plain_alpha = _clean(text)
    lines = [
        f"{'═' * 60}",
        f"  شفرة المفتاح التلقائي (Auto-Key Cipher) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 60}",
        f"  بذرة المفتاح (Seed): {seed_clean}",
        f"  الجزء الأبجدي من النص: {plain_alpha}",
    ]
    if not do_decrypt:
        key_stream = _build_keystream_encrypt(plain_alpha, seed_clean)
        key_str = ''.join(chr(k + ord('A')) for k in key_stream)
        lines += [
            f"  تيار المفتاح: {key_str}",
            f"  [{seed_clean}] + [{plain_alpha[:max(0,len(plain_alpha)-len(seed_clean))]}]",
            f"{'─' * 60}",
            "  الحساب حرفاً بحرف (P + K) mod 26:",
        ]
        tracker = get_keystream(text, seed, False)
        for p, k, c in tracker[:20]:
            pv = ord(p) - ord('A')
            kv = ord(k) - ord('A')
            lines.append(f"    P='{p}'({pv:2d}) K='{k}'({kv:2d}) → ({pv}+{kv}) mod 26 = {c:2d} → '{chr(c+ord('A'))}'")
        if len(tracker) > 20:
            lines.append(f"    ... و {len(tracker)-20} حرفاً آخر")
    else:
        cipher_alpha = plain_alpha
        key_stream, plain_vals = _build_keystream_decrypt(cipher_alpha, seed_clean)
        key_str = ''.join(chr(k + ord('A')) for k in key_stream)
        lines += [
            f"  تيار المفتاح (مُعاد بناؤه): {key_str}",
            f"{'─' * 60}",
            "  الحساب حرفاً بحرف (C - K) mod 26:",
        ]
        for i, (c_char, k, p) in enumerate(zip(cipher_alpha, key_stream, plain_vals)):
            if i >= 20:
                lines.append(f"    ... و {len(cipher_alpha)-20} حرفاً آخر")
                break
            cv = ord(c_char) - ord('A')
            lines.append(f"    C='{c_char}'({cv:2d}) K='{chr(k+ord('A'))}'({k:2d}) → ({cv}-{k}) mod 26 = {p:2d} → '{chr(p+ord('A'))}'")
    return '\n'.join(lines)
