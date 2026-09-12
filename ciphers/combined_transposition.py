"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة التبديل المدمج (Rail Fence + Keyed Columnar Transposition)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- تطبيق مرحلتين من التشفير المتتاليتين:
  المرحلة ①: شفرة سياج السكة (Rail Fence) — تبديل بالتموج.
  المرحلة ②: شفرة التبديل العمودي بالمفتاح (Keyed Permutation) — تبديل بالمفتاح.
- الجمع بين مرحلتين يُقوّي الأمان ويُصعّب التحليل.
- فك التشفير: تطبيق المرحلتين بالعكس (Keyed⁻¹ ثم Rail Fence⁻¹).
=============================================================================
"""

from ciphers import rail_fence, keyed_permutation


def encrypt(text: str, rails: int, key: str) -> tuple[str, str]:
    """
    التشفير المدمج
    ---------------
    :returns: (intermediate, final) — الناتج الوسيط وبعد المرحلتين
    """
    # المرحلة ①: Rail Fence
    intermediate = rail_fence.encrypt(text, rails)
    # المرحلة ②: Keyed Permutation
    final = keyed_permutation.encrypt(intermediate, key)
    return intermediate, final


def decrypt(text: str, rails: int, key: str) -> tuple[str, str]:
    """
    فك التشفير المدمج
    -----------------
    :returns: (intermediate, final) — بعد فك Keyed⁻¹ وبعد فك Rail Fence⁻¹
    """
    # المرحلة ②⁻¹: فك Keyed Permutation أولاً
    intermediate = keyed_permutation.decrypt(text, key)
    # المرحلة ①⁻¹: فك Rail Fence
    final = rail_fence.decrypt(intermediate, rails)
    return intermediate, final


def get_steps(text: str, rails: int, key: str, do_decrypt: bool = False) -> str:
    """توليد خطوات العملية المدمجة في سجل الخطوات"""
    lines = [
        f"{'═' * 60}",
        f"  التشفير المدمج (Rail Fence + Keyed Permutation) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 60}",
        f"  معلمات Rail Fence: عدد السكك = {rails}",
        f"  مفتاح Keyed Permutation: {key.upper()}",
        f"{'─' * 60}",
    ]
    if not do_decrypt:
        intermediate, final = encrypt(text, rails, key)
        lines += [
            f"  ① المرحلة الأولى — Rail Fence (rails={rails}):",
            f"     النص الأصلي:   {text}",
            f"     الناتج الوسيط: {intermediate}",
            f"  ② المرحلة الثانية — Keyed Permutation (key={key.upper()}):",
            f"     المدخل:        {intermediate}",
            f"     النص المشفر:   {final}",
        ]
    else:
        intermediate, final = decrypt(text, rails, key)
        lines += [
            f"  ② العكسية — فك Keyed Permutation (key={key.upper()}):",
            f"     النص المشفر:   {text}",
            f"     الناتج الوسيط: {intermediate}",
            f"  ① العكسية — فك Rail Fence (rails={rails}):",
            f"     المدخل:        {intermediate}",
            f"     النص الأصلي:   {final}",
        ]
    return '\n'.join(lines)
