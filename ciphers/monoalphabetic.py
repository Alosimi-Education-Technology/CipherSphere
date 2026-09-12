"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة الاستبدال الأبجدي (Monoalphabetic Substitution Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- استبدال أحادي ثابت يربط كل حرف من A-Z بحرف مخصص في المفتاح.
=============================================================================
"""

def process(text: str, key: str, decrypt: bool = False) -> str:
    """تشفير وفك تشفير جدول الاستبدال الثابت"""
    clean_k = ''.join(c.upper() for c in key if c.isalpha() and c.isascii())
    full_key = ''
    for c in clean_k + 'ZYXWVUTSRQPONMLKJIHGFEDCBA':
        if c not in full_key: full_key += c
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    if not decrypt:
        mapping = {alphabet[i]: full_key[i] for i in range(26)}
        mapping.update({alphabet[i].lower(): full_key[i].lower() for i in range(26)})
    else:
        mapping = {full_key[i]: alphabet[i] for i in range(26)}
        mapping.update({full_key[i].lower(): alphabet[i].lower() for i in range(26)})
    return ''.join(mapping.get(c, c) for c in text)
