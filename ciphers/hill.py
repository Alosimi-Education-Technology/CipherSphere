"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة هيل (Hill Cipher) — دعم 2x2 و 3x3
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة:
- شفرة هيل هي شفرة متعددة الأحرف (Polygraphic Substitution Cipher).
- التشفير: C = K × P (mod 26)
- فك التشفير: P = K⁻¹ × C (mod 26)
- شرط التشفير: det(K) يجب أن يكون أولياً مع 26 (gcd(det, 26) = 1)
- مدعوم: مصفوفات 2×2 و 3×3
=============================================================================
"""

import math
import re


# ═══════════════════════════════════════════════════════════
# دوال مساعدة مشتركة
# ═══════════════════════════════════════════════════════════

def _mod_inverse(a: int, m: int = 26) -> int:
    """إيجاد المعكوس الضربي لـ a mod m"""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"العدد {a} ليس له معكوس ضربي modulo {m}.")


def _mat_mul(A: list, B: list, mod: int = 26) -> list:
    """ضرب مصفوفتين مربعتين mod m"""
    n = len(A)
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            for k in range(n):
                C[i][j] = (C[i][j] + A[i][k] * B[k][j]) % mod
    return C


def _mat_vec_mul(M: list, v: list, mod: int = 26) -> list:
    """ضرب مصفوفة في متجه mod m"""
    n = len(M)
    return [sum(M[i][j] * v[j] for j in range(n)) % mod for i in range(n)]


# ═══════════════════════════════════════════════════════════
# مصفوفة 2×2
# ═══════════════════════════════════════════════════════════

def _det2(m: list) -> int:
    """محدد المصفوفة 2×2 mod 26"""
    return (m[0][0] * m[1][1] - m[0][1] * m[1][0]) % 26


def _inverse2(m: list, det: int) -> list:
    """معكوس مصفوفة 2×2 mod 26"""
    det_inv = _mod_inverse(det, 26)
    a, b = m[0][0], m[0][1]
    c, d = m[1][0], m[1][1]
    return [
        [(d * det_inv) % 26, ((-b) * det_inv) % 26],
        [((-c) * det_inv) % 26, (a * det_inv) % 26],
    ]


# ═══════════════════════════════════════════════════════════
# مصفوفة 3×3
# ═══════════════════════════════════════════════════════════

def _det3(m: list) -> int:
    """محدد المصفوفة 3×3 mod 26 (قاعدة ساروس)"""
    a = m
    det = (
        a[0][0] * (a[1][1]*a[2][2] - a[1][2]*a[2][1]) -
        a[0][1] * (a[1][0]*a[2][2] - a[1][2]*a[2][0]) +
        a[0][2] * (a[1][0]*a[2][1] - a[1][1]*a[2][0])
    ) % 26
    return det


def _cofactor_matrix(m: list) -> list:
    """مصفوفة المصاحبات (Cofactor Matrix) لمصفوفة 3×3"""
    n = 3
    cof = [[0]*n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            # المصفوفة الجزئية (Minor) بعد حذف الصف i والعمود j
            minor = [
                [m[r][c] for c in range(n) if c != j]
                for r in range(n) if r != i
            ]
            minor_det = (minor[0][0]*minor[1][1] - minor[0][1]*minor[1][0])
            cof[i][j] = ((-1)**(i+j)) * minor_det
    return cof


def _transpose(m: list) -> list:
    """نقل المصفوفة (Transpose)"""
    n = len(m)
    return [[m[j][i] for j in range(n)] for i in range(n)]


def _inverse3(m: list, det: int) -> list:
    """معكوس مصفوفة 3×3 mod 26 باستخدام Adjugate"""
    det_inv = _mod_inverse(det % 26, 26)
    cof = _cofactor_matrix(m)
    adj = _transpose(cof)  # المصفوفة المصاحبة (Adjugate = Transpose of Cofactor)
    inv = [[(adj[i][j] * det_inv) % 26 for j in range(3)] for i in range(3)]
    return inv


# ═══════════════════════════════════════════════════════════
# واجهة التحليل المشتركة
# ═══════════════════════════════════════════════════════════

def parse_key_matrix(key: str, size: int = 2):
    """
    تحليل المفتاح وتحويله إلى مصفوفة size×size
    -------------------------------------------
    - size=2: يقبل 4 أحرف أو 4 أرقام
    - size=3: يقبل 9 أحرف أو 9 أرقام
    :returns: (matrix, det)
    """
    n = size
    needed = n * n

    # محاولة قراءة أحرف
    letters = ''.join(c.upper() for c in key if c.isalpha() and c.isascii())
    if len(letters) == needed:
        vals = [ord(c) - ord('A') for c in letters]
    else:
        nums = re.findall(r'-?\d+', key)
        if len(nums) == needed:
            vals = [int(x) % 26 for x in nums]
        else:
            raise ValueError(
                f"مفتاح Hill {n}×{n} يتطلب {needed} قيمة. "
                f"أدخل {needed} حرفاً إنجليزياً أو {needed} رقماً مفصولاً بفواصل."
            )

    # بناء المصفوفة
    matrix = [vals[i*n:(i+1)*n] for i in range(n)]

    # حساب المحدد
    det = _det2(matrix) if n == 2 else _det3(matrix)

    if math.gcd(det % 26, 26) != 1:
        raise ValueError(
            f"المصفوفة غير قابلة للعكس! det(K) = {det} mod 26 = {det%26}, "
            f"و gcd({det%26}, 26) = {math.gcd(det%26, 26)} ≠ 1.\n"
            f"اختر مصفوفة مختلفة."
        )
    return matrix, det


def get_inverse_matrix(matrix: list, det: int) -> list:
    """حساب معكوس المصفوفة حسب حجمها"""
    n = len(matrix)
    if n == 2:
        return _inverse2(matrix, det % 26)
    elif n == 3:
        return _inverse3(matrix, det % 26)
    raise ValueError(f"الحجم {n}×{n} غير مدعوم.")


# ═══════════════════════════════════════════════════════════
# التشفير وفك التشفير
# ═══════════════════════════════════════════════════════════

def encrypt(text: str, key: str, size: int = 2) -> str:
    """
    تشفير النص بشفرة هيل
    ---------------------
    C = K × P (mod 26)
    """
    matrix, det = parse_key_matrix(key, size)
    n = size

    clean = ''.join(c.upper() for c in text if c.isalpha() and c.isascii())
    if not clean:
        raise ValueError("النص لا يحتوي على أحرف إنجليزية قابلة للتشفير.")

    # حشو النص ليكون طوله مضاعفاً لـ n
    while len(clean) % n != 0:
        clean += 'X'

    result = []
    for i in range(0, len(clean), n):
        vec = [ord(clean[i+j]) - ord('A') for j in range(n)]
        out = _mat_vec_mul(matrix, vec)
        result.extend(chr(v + ord('A')) for v in out)
    return ''.join(result)


def decrypt(text: str, key: str, size: int = 2) -> str:
    """
    فك تشفير شفرة هيل
    ------------------
    P = K⁻¹ × C (mod 26)
    """
    matrix, det = parse_key_matrix(key, size)
    inv_matrix = get_inverse_matrix(matrix, det)
    n = size

    clean = ''.join(c.upper() for c in text if c.isalpha() and c.isascii())
    if not clean or len(clean) % n != 0:
        raise ValueError(
            f"النص المشفر يجب أن يتكون من مضاعف {n} من الأحرف الإنجليزية."
        )

    result = []
    for i in range(0, len(clean), n):
        vec = [ord(clean[i+j]) - ord('A') for j in range(n)]
        out = _mat_vec_mul(inv_matrix, vec)
        result.extend(chr(v + ord('A')) for v in out)
    return ''.join(result)


# ═══════════════════════════════════════════════════════════
# سجل الخطوات الرياضية
# ═══════════════════════════════════════════════════════════

def get_steps(text: str, key: str, size: int = 2, do_decrypt: bool = False) -> str:
    """توليد خطوات التشفير الرياضية للعرض"""
    matrix, det = parse_key_matrix(key, size)
    inv_matrix = get_inverse_matrix(matrix, det)
    n = size

    active_matrix = inv_matrix if do_decrypt else matrix
    det_inv = _mod_inverse(det % 26, 26)

    lines = [
        f"{'═' * 60}",
        f"  شفرة هيل (Hill Cipher {n}×{n}) — {'فك تشفير' if do_decrypt else 'تشفير'}",
        f"{'═' * 60}",
        f"  مصفوفة المفتاح K ({n}×{n}):",
    ]
    for row in matrix:
        lines.append("    [" + "  ".join(f"{v:3d}" for v in row) + "  ]")
    lines += [
        f"  det(K) mod 26 = {det % 26}",
        f"  det⁻¹ mod 26  = {det_inv}",
        f"  gcd({det%26}, 26) = {math.gcd(det%26, 26)} ✓",
        f"{'─' * 60}",
        f"  مصفوفة {'المعكوس K⁻¹' if do_decrypt else 'الاستخدام K'} ({n}×{n}):",
    ]
    for row in active_matrix:
        lines.append("    [" + "  ".join(f"{v:3d}" for v in row) + "  ]")

    # عرض أول كتلة من النص
    clean = ''.join(c.upper() for c in text if c.isalpha() and c.isascii())
    while len(clean) % n != 0:
        clean += 'X'

    lines.append(f"{'─' * 60}")
    lines.append(f"  معالجة كتلة بكتلة (حجم الكتلة = {n}):")
    for i in range(0, min(len(clean), n * 4), n):
        vec = [ord(clean[i+j]) - ord('A') for j in range(n)]
        out = _mat_vec_mul(active_matrix, vec)
        in_chars = ''.join(clean[i:i+n])
        out_chars = ''.join(chr(v + ord('A')) for v in out)
        lines.append(f"    [{in_chars}] → [{out_chars}]  (متجه الدخل: {vec}, متجه الخرج: {out})")

    if len(clean) > n * 4:
        lines.append(f"    ... و {len(clean)//n - 4} كتلة أخرى")
    return '\n'.join(lines)
