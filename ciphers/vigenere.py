"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة فيجنير (Vigenère Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- شفرة فيجنير هي شفرة استبدال متعددة الأبجديات (Polyalphabetic Substitution Cipher).
- تكرر الكلمة المفتاحية (Key) على طول النص المراد تشفيره.
- التشفير: C_i = (P_i + K_i) mod 26
- فك التشفير: P_i = (C_i - K_i) mod 26
=============================================================================
"""

def _clean_key(key: str) -> str:
    """تنظيف الكلمة المفتاحية والإبقاء على الأحرف الإنجليزية فقط وتحويلها لكبيرة"""
    clean = ''.join(c.upper() for c in key if c.isalpha() and c.isascii())
    if not clean:
        raise ValueError('مفتاح Vigenère يجب أن يحتوي على أحرف إنجليزية فقط.')
    return clean

def encrypt(text: str, key: str) -> str:
    """تشفير النص باستخدام شفرة فيجنير"""
    key = _clean_key(key)
    result, key_idx = [], 0
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            # حساب مقدار الإزاحة من الحرف الحالي في المفتاح
            shift = ord(key[key_idx % len(key)]) - ord('A')
            # المعادلة: C_i = (P_i + K_i) mod 26
            result.append(chr((ord(char) - base + shift) % 26 + base))
            key_idx += 1
        else:
            result.append(char)
    return ''.join(result)

def decrypt(text: str, key: str) -> str:
    """فك تشفير شفرة فيجنير"""
    key = _clean_key(key)
    result, key_idx = [], 0
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[key_idx % len(key)]) - ord('A')
            # المعادلة: P_i = (C_i - K_i) mod 26
            result.append(chr((ord(char) - base - shift) % 26 + base))
            key_idx += 1
        else:
            result.append(char)
    return ''.join(result)
