"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة السكة المتعرجة (Rail Fence Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- شفرة إعادة ترتيب (Transposition Cipher) لا تستبدل الأحرف بل تغير أماكنها.
- تمثل كتابة الأحرف بشكل متموج على شكل سكة (Rails) ثم قراءتها صفاً صفاً.
=============================================================================
"""

def encrypt(text: str, rails: int) -> str:
    """تشفير النص بإعادة الترتيب المتموج على المسارات"""
    if rails <= 1 or rails >= len(text):
        return text
    fence = [[] for _ in range(rails)]
    row, step = 0, 1
    for char in text:
        fence[row].append(char)
        if row == 0: step = 1
        elif row == rails - 1: step = -1
        row += step
    return ''.join(''.join(r) for r in fence)

def decrypt(cipher: str, rails: int) -> str:
    """فك تشفير النص باسترجاع مسار السكة المتموج"""
    if rails <= 1 or rails >= len(cipher):
        return cipher
    pattern = []
    row, step = 0, 1
    for _ in cipher:
        pattern.append(row)
        if row == 0: step = 1
        elif row == rails - 1: step = -1
        row += step
    counts = [pattern.count(i) for i in range(rails)]
    matrix, idx = [], 0
    for count in counts:
        matrix.append(list(cipher[idx:idx + count]))
        idx += count
    positions = [0] * rails
    result = []
    for r in pattern:
        result.append(matrix[r][positions[r]])
        positions[r] += 1
    return ''.join(result)
