"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة أفاين (Affine Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- شفرة أفاين هي تعميم لكلٍّ من شفرة قيصر وشفرة الضرب.
- التشفير:   C(x) = (a*x + b) mod 26
- فك التشفير: P(x) = a⁻¹ * (x - b) mod 26
- المفتاح مزدوج: (a, b) حيث يجب gcd(a, 26) = 1
=============================================================================
"""

import math


VALID_A = [a for a in range(1, 27) if math.gcd(a, 26) == 1]


def mod_inverse(a: int, m: int = 26) -> int:
    """إيجاد المعكوس الضربي لـ a modulo m"""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"لا يوجد معكوس ضربي للعدد {a} mod {m}.")


def validate_key(a: int, b: int) -> None:
    """التحقق من صلاحية المفتاح (a, b)"""
    if math.gcd(a, 26) != 1:
        valid = ', '.join(map(str, VALID_A))
        raise ValueError(
            f"المعامل a={a} غير صالح! gcd({a},26)={math.gcd(a,26)} ≠ 1.\n"
            f"قيم a المقبولة: {valid}"
        )
    if not (0 <= b <= 25):
        raise ValueError(f"المعامل b={b} يجب أن يكون بين 0 و25.")


def encrypt(text: str, a: int, b: int) -> str:
    """
    تشفير النص بشفرة أفاين
    ----------------------
    C(x) = (a*x + b) mod 26
    """
    validate_key(a, b)
    result = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            x = ord(char) - base
            c = (a * x + b) % 26
            result.append(chr(c + base))
        else:
            result.append(char)
    return ''.join(result)


def decrypt(text: str, a: int, b: int) -> str:
    """
    فك تشفير شفرة أفاين
    -------------------
    P(x) = a⁻¹ * (x - b) mod 26
    """
    validate_key(a, b)
    a_inv = mod_inverse(a, 26)
    result = []
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            x = ord(char) - base
            p = (a_inv * (x - b)) % 26
            result.append(chr(p + base))
        else:
            result.append(char)
    return ''.join(result)


def get_steps(text: str, a: int, b: int, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية الرياضية للعرض في سجل الخطوات"""
    validate_key(a, b)
    a_inv = mod_inverse(a, 26)
    lines = [
        f"{'═' * 55}",
        f"  شفرة أفاين (Affine Cipher) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 55}",
        f"  المعامل الضربي a = {a}",
        f"  المعامل الجمعي b = {b}",
        f"  المعكوس الضربي a⁻¹ = {a_inv}",
        f"  gcd({a}, 26) = {math.gcd(a,26)} ✓",
    ]
    if do_decrypt:
        lines.append(f"  المعادلة: P(x) = {a_inv}×(x - {b}) mod 26")
    else:
        lines.append(f"  المعادلة: C(x) = ({a}×x + {b}) mod 26")
    lines.append(f"{'─' * 55}")
    lines.append("  المعالجة حرفاً بحرف:")
    clean = [(c, i) for i, c in enumerate(text) if c.isalpha() and c.isascii()]
    for char, _ in clean[:20]:
        base = ord('A') if char.isupper() else ord('a')
        x = ord(char) - base
        if do_decrypt:
            result = (a_inv * (x - b)) % 26
            lines.append(f"    '{char}' ({x:2d}) → {a_inv}×({x}-{b}) mod 26 = {result:2d} → '{chr(result+base)}'")
        else:
            result = (a * x + b) % 26
            lines.append(f"    '{char}' ({x:2d}) → ({a}×{x}+{b}) mod 26 = {result:2d} → '{chr(result+base)}'")
    if len(clean) > 20:
        lines.append(f"    ... و {len(clean)-20} حرفاً آخر")
    return '\n'.join(lines)
