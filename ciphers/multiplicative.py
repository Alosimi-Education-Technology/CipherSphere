"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة الضرب (Multiplicative Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- شفرة الضرب هي شفرة استبدال أحادية (Monoalphabetic Substitution Cipher).
- تقوم بضرب رتبة كل حرف بمعامل ثابت (key) ثم أخذ الناتج mod 26.
- التشفير:   C(x) = (a * x) mod 26
- فك التشفير: P(x) = (a⁻¹ * x) mod 26
- شرط التشفير: يجب أن يكون gcd(a, 26) = 1
  المعاملات الصالحة: 1,3,5,7,9,11,15,17,19,21,23,25
=============================================================================
"""

import math


# ─── المعاملات المقبولة (coprime مع 26) ────────────────────────────────────
VALID_KEYS = [a for a in range(1, 27) if math.gcd(a, 26) == 1]


def mod_inverse(a: int, m: int = 26) -> int:
    """
    إيجاد المعكوس الضربي للعدد a بمقياس m (modulo 26)
    -------------------------------------------------
    نبحث عن x بحيث: (a * x) % m == 1
    """
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"العدد {a} لا يملك معكوساً ضربياً mod {m}. يجب أن يكون gcd({a},{m})=1.")


def validate_key(a: int) -> None:
    """التحقق من صلاحية المعامل a (يجب أن يكون gcd(a,26)=1)"""
    if math.gcd(a, 26) != 1:
        valid = ', '.join(map(str, VALID_KEYS))
        raise ValueError(
            f"المعامل a={a} غير صالح! gcd({a},26)={math.gcd(a,26)} ≠ 1.\n"
            f"المعاملات المقبولة: {valid}"
        )


def encrypt(text: str, a: int) -> str:
    """
    تشفير النص بشفرة الضرب
    ----------------------
    C(x) = (a * x) mod 26
    """
    validate_key(a)
    result = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            x = ord(char) - base
            c = (a * x) % 26
            result.append(chr(c + base))
        else:
            result.append(char)
    return ''.join(result)


def decrypt(text: str, a: int) -> str:
    """
    فك تشفير شفرة الضرب
    -------------------
    P(x) = (a⁻¹ * x) mod 26
    """
    validate_key(a)
    a_inv = mod_inverse(a, 26)
    result = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            x = ord(char) - base
            p = (a_inv * x) % 26
            result.append(chr(p + base))
        else:
            result.append(char)
    return ''.join(result)


def get_steps(text: str, a: int, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية الرياضية للعرض في سجل الخطوات"""
    validate_key(a)
    a_inv = mod_inverse(a, 26)
    lines = [
        f"{'═' * 55}",
        f"  شفرة الضرب (Multiplicative Cipher) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 55}",
        f"  المعامل a = {a}",
        f"  المعكوس الضربي a⁻¹ = {a_inv}  (لأن {a}×{a_inv} mod 26 = {(a*a_inv)%26})",
        f"  gcd({a}, 26) = {math.gcd(a,26)} ✓",
        f"  المعادلة: {'P(x) = (' + str(a_inv) + ' × x) mod 26' if do_decrypt else 'C(x) = (' + str(a) + ' × x) mod 26'}",
        f"{'─' * 55}",
        "  المعالجة حرفاً بحرف:",
    ]
    key_used = a_inv if do_decrypt else a
    clean = [(c, i) for i, c in enumerate(text) if c.isalpha() and c.isascii()]
    for char, _ in clean[:20]:  # أول 20 حرف
        base = ord('A') if char.isupper() else ord('a')
        x = ord(char) - base
        result = (key_used * x) % 26
        lines.append(f"    '{char}' ({x:2d}) → ({key_used}×{x}) mod 26 = {result:2d} → '{chr(result+base)}'")
    if len(clean) > 20:
        lines.append(f"    ... و {len(clean)-20} حرفاً آخر")
    return '\n'.join(lines)
