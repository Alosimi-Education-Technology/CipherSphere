"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة بلايفير (Playfair Cipher 5x5)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- أول شفرة استبدال ثنائية (Digram Substitution Cipher) في التاريخ.
- تبني مصفوفة 5x5 تحتوي على أحرف المفتاح ثم بقية الأبجدية الإنجليزية (مع إدماج I/J).
- تقسم النص لأزواج ثنائية وتطبق 3 قواعد:
  1. نفس الصف: الإزاحة لليمين (تشفير) أو لليسار (فك تشفير).
  2. نفس العمود: الإزاحة للأسفل (تشفير) أو للأعلى (فك تشفير).
  3. صفوف وأعمدة مختلفة (مستطيل): استبدال كل حرف بالحرف في نفس صفه وعمود الحرف الآخر.
=============================================================================
"""

def generate_matrix(key: str):
    """توليد مصفوفة Playfair بحجم 5x5 وتحديد مواقع الأحرف فيها"""
    clean_key = ''.join(c.upper() for c in key if c.isalpha() and c.isascii()).replace('J', 'I')
    alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'
    seen, matrix = set(), []
    for c in clean_key + alphabet:
        if c not in seen:
            seen.add(c)
            matrix.append(c)
    grid = [matrix[i:i + 5] for i in range(0, 25, 5)]
    positions = {grid[r][c]: (r, c) for r in range(5) for c in range(5)}
    return grid, positions

def prepare_text(text: str):
    """تقسيم النص إلى كتل ثنائية (Pairs) وحشو الأحرف المتكررة بـ X"""
    raw = ''.join(c.upper() for c in text if c.isalpha() and c.isascii()).replace('J', 'I')
    pairs, i = [], 0
    while i < len(raw):
        a = raw[i]
        if i + 1 >= len(raw):
            pairs.append((a, 'X'))
            i += 1
        elif a == raw[i + 1]:
            pairs.append((a, 'X'))
            i += 1
        else:
            pairs.append((a, raw[i + 1]))
            i += 2
    return pairs

def transform(text: str, key: str, decrypt: bool = False) -> str:
    """تشفير أو فك تشفير النص تطبيقاً لقواعد Playfair الثلاث"""
    grid, positions = generate_matrix(key)
    pairs = prepare_text(text)
    shift = -1 if decrypt else 1
    result = []
    for a, b in pairs:
        r1, c1 = positions[a]
        r2, c2 = positions[b]
        # القاعدة 1: الأحرف في نفس الصف -> إزاحة دائرية أفقية
        if r1 == r2:
            result.append(grid[r1][(c1 + shift) % 5] + grid[r2][(c2 + shift) % 5])
        # القاعدة 2: الأحرف في نفس العمود -> إزاحة دائرية رأسية
        elif c1 == c2:
            result.append(grid[(r1 + shift) % 5][c1] + grid[(r2 + shift) % 5][c2])
        # القاعدة 3: الأحرف تشكل مستطيل -> تبديل الأعمدة
        else:
            result.append(grid[r1][c2] + grid[r2][c1])
    return ''.join(result)
