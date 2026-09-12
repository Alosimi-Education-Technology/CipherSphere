"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة التبديل بالمفتاح (Keyed Columnar Transposition Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- شفرة تبديل عمودية مع مفتاح حرفي (Columnar Transposition with Keyword).
- الفكرة:
  1. نكتب النص في شبكة مستطيلة بعدد أعمدة = طول المفتاح.
  2. نرتّب الأعمدة ترتيباً أبجدياً حسب حروف المفتاح.
  3. نقرأ الأعمدة بترتيبها الجديد للحصول على النص المشفر.
- فك التشفير يُعيد بناء الشبكة ثم يقرأها سطراً سطراً.
=============================================================================
"""

import math


def _get_column_order(key: str) -> list[int]:
    """
    حساب ترتيب الأعمدة بالترتيب الأبجدي للمفتاح
    -----------------------------------------------
    مثال: key='HACK' → حروف مرتبة: A,C,H,K → أعمدة: [1,2,0,3]
    """
    key_upper = key.upper()
    indexed = sorted(range(len(key_upper)), key=lambda i: key_upper[i])
    return indexed


def encrypt(text: str, key: str) -> str:
    """
    تشفير النص بشفرة التبديل العمودي بالمفتاح
    ------------------------------------------
    """
    if not key.isalpha():
        raise ValueError("مفتاح التبديل يجب أن يحتوي على أحرف إنجليزية فقط.")
    col_count = len(key)
    # حشو النص بـ X إن احتجنا
    padded_len = math.ceil(len(text) / col_count) * col_count
    padded = text.ljust(padded_len, 'X')
    row_count = padded_len // col_count

    # بناء الشبكة (قراءة سطراً سطراً)
    grid = [list(padded[i * col_count:(i + 1) * col_count]) for i in range(row_count)]

    # ترتيب الأعمدة
    order = _get_column_order(key)

    # قراءة الأعمدة بترتيبها الجديد
    result = []
    for col in order:
        for row in range(row_count):
            result.append(grid[row][col])
    return ''.join(result)


def decrypt(text: str, key: str) -> str:
    """
    فك تشفير شفرة التبديل العمودي بالمفتاح
    ----------------------------------------
    """
    if not key.isalpha():
        raise ValueError("مفتاح التبديل يجب أن يحتوي على أحرف إنجليزية فقط.")
    col_count = len(key)
    if len(text) % col_count != 0:
        raise ValueError(
            f"طول النص المشفر ({len(text)}) لا يقبل القسمة على طول المفتاح ({col_count})."
        )
    row_count = len(text) // col_count

    # ترتيب الأعمدة
    order = _get_column_order(key)

    # إعادة بناء الشبكة عموداً عموداً
    grid = [['' for _ in range(col_count)] for _ in range(row_count)]
    idx = 0
    for col in order:
        for row in range(row_count):
            grid[row][col] = text[idx]
            idx += 1

    # قراءة الشبكة سطراً سطراً
    result = ''.join(''.join(row) for row in grid)
    return result.rstrip('X')  # إزالة حشو النهاية


def get_grid_display(text: str, key: str) -> list[list[str]]:
    """
    إرجاع الشبكة قبل إعادة الترتيب للعرض البصري في الواجهة
    """
    col_count = len(key)
    padded_len = math.ceil(len(text) / col_count) * col_count
    padded = text.ljust(padded_len, 'X')
    row_count = padded_len // col_count
    return [list(padded[i * col_count:(i + 1) * col_count]) for i in range(row_count)]


def get_inverse_permutation(key: str) -> list[int]:
    """
    حساب التبديل العكسي للمفتاح (للاستخدام في فك التشفير)
    """
    order = _get_column_order(key)
    inverse = [0] * len(order)
    for pos, col in enumerate(order):
        inverse[col] = pos
    return inverse


def get_steps(text: str, key: str, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية الرياضية للعرض في سجل الخطوات"""
    order = _get_column_order(key)
    inverse = get_inverse_permutation(key)
    col_count = len(key)

    lines = [
        f"{'═' * 60}",
        f"  شفرة التبديل بالمفتاح (Keyed Columnar Transposition) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 60}",
        f"  المفتاح: {key.upper()}",
        f"  ترتيب الأعمدة (بالترتيب الأبجدي): {order}",
        f"  التبديل العكسي: {inverse}",
        f"  عدد الأعمدة: {col_count}",
    ]
    if not do_decrypt:
        padded_len = math.ceil(len(text) / col_count) * col_count
        padded = text.ljust(padded_len, 'X')
        row_count = padded_len // col_count
        lines += [
            f"  عدد الصفوف: {row_count}",
            f"{'─' * 60}",
            "  الشبكة قبل إعادة الترتيب:",
        ]
        grid = get_grid_display(text, key)
        header = "  المفتاح → " + "  ".join(f"[{key.upper()[i]}]" for i in range(col_count))
        lines.append(header)
        for row in grid:
            lines.append("           " + "   ".join(f" {c} " for c in row))
        lines.append(f"{'─' * 60}")
        lines.append(f"  ترتيب القراءة: الأعمدة {order} بالتسلسل")
        lines.append(f"  النص المشفر الناتج: {encrypt(text, key)}")
    else:
        lines += [
            f"{'─' * 60}",
            "  إعادة بناء الشبكة من النص المشفر...",
            f"  التبديل العكسي المستخدم: {inverse}",
            f"  النص الأصلي المُستعاد: {decrypt(text, key)}",
        ]
    return '\n'.join(lines)
